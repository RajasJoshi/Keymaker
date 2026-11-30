#include "keymaker/device.hpp"

#include "keymaker/base64.hpp"
#include "keymaker/constants.hpp"
#include "keymaker/msg.hpp"
#include "ossl.hpp"

#include <algorithm>
#include <limits>
#include <openssl/pem.h>

namespace keymaker::device {

namespace {
Result<Bytes> pem_to_der(std::string_view pem) {
    if (pem.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        return fail(ErrorKind::Invalid, "device certificate PEM too large");
    }
    const ossl::BioPtr bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
    const ossl::X509Ptr x(bio ? PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr) : nullptr);
    if (!x) {
        ossl::drain_errors();
        return fail(ErrorKind::Invalid, "device certificate is not a PEM X.509 certificate");
    }
    unsigned char* der = nullptr;
    const int len = i2d_X509(x.get(), &der);
    if (len <= 0 || der == nullptr) {
        ossl::drain_errors();
        return fail(ErrorKind::Invalid, "cannot encode device certificate");
    }
    // C-interop: OpenSSL returns (pointer, length).
#pragma clang unsafe_buffer_usage begin
    Bytes out(der, der + len); // NOLINT(cppcoreguidelines-pro-bounds-pointer-arithmetic)
#pragma clang unsafe_buffer_usage end
    OPENSSL_free(der);
    return out;
}

std::uint64_t lock_seconds(std::uint32_t failures) {
    const std::uint32_t exp = std::min<std::uint32_t>(failures - kMaxFreeAttempts, 16);
    return std::min<std::uint64_t>(kLockBaseSecs << exp, kLockMaxSecs);
}
} // namespace

Result<std::shared_ptr<const DeviceIdentity>> DeviceIdentity::from_pem(std::string_view device_id,
                                                                       std::string_view cert_pem,
                                                                       std::string_view key_pem,
                                                                       spake2plus::VerifierRecord verifier) {
    if (!is_valid_device_id(device_id)) {
        return fail(ErrorKind::Invalid, "device id must be 6 uppercase hex characters");
    }
    auto key = crypto::EcKey::from_pkcs8_pem(key_pem);
    if (!key) {
        return fail(key.error());
    }
    return from_key(device_id, cert_pem, std::move(*key), std::move(verifier));
}

Result<std::shared_ptr<const DeviceIdentity>> DeviceIdentity::from_key(std::string_view device_id,
                                                                       std::string_view cert_pem, crypto::EcKey key,
                                                                       spake2plus::VerifierRecord verifier) {
    if (!is_valid_device_id(device_id)) {
        return fail(ErrorKind::Invalid, "device id must be 6 uppercase hex characters");
    }
    auto der = pem_to_der(cert_pem);
    if (!der) {
        return fail(der.error());
    }
    // The key must belong to the certificate, or every session would fail at
    // the configurator's signature check (and with R18 the two arrive separately).
    const unsigned char* p = der->data();
    const ossl::X509Ptr x(d2i_X509(nullptr, &p, ossl::to_int(der->size())));
    if (!x || EVP_PKEY_eq(X509_get0_pubkey(x.get()), key.native()) != 1) {
        ossl::drain_errors();
        return fail(ErrorKind::Invalid, "device key does not belong to the device certificate");
    }
    return std::make_shared<const DeviceIdentity>(DeviceIdentity{.device_id = std::string(device_id),
                                                                 .cert_der = std::move(*der),
                                                                 .signing_key = std::move(key),
                                                                 .verifier = std::move(verifier)});
}

DeviceSession::DeviceSession(std::shared_ptr<const DeviceIdentity> id) : id_(std::move(id)) {}

DeviceSession::DeviceSession(std::shared_ptr<const DeviceIdentity> id, spake2plus::Scalar fixed_y)
    : id_(std::move(id)), fixed_y_(std::move(fixed_y)) {}

bool DeviceSession::is_authenticated() const noexcept {
    return std::holds_alternative<Ready>(phase_);
}
bool DeviceSession::is_closed() const noexcept {
    return std::holds_alternative<Closed>(phase_);
}

std::vector<DeviceEvent> DeviceSession::handle(ByteView raw, AttemptStore& store, std::uint64_t now_unix) {
    auto r = handle_inner(raw, store, now_unix);
    if (r) {
        return std::move(*r);
    }
    return fail_session(r.error());
}

std::vector<DeviceEvent> DeviceSession::fail_session(const Error& e) {
    const std::string_view code = e.kind() == ErrorKind::Version ? "version" : "protocol";
    std::vector<DeviceEvent> out;
    if (auto* r = std::get_if<Ready>(&phase_)) {
        // Best effort: if even this cannot be sealed (record limit), just close.
        if (auto rec = r->chan.seal(msg::inner_error(code, std::nullopt, e.message()))) {
            out.emplace_back(SendEvent{std::move(*rec)});
        }
    } else if (!std::holds_alternative<Closed>(phase_)) {
        out.emplace_back(SendEvent{msg::plain_error(code, std::nullopt)}); // no keys yet
    }
    phase_ = Closed{};
    out.emplace_back(CloseEvent{e.message()});
    return out;
}

Result<std::vector<DeviceEvent>> DeviceSession::handle_inner(ByteView raw, AttemptStore& store, std::uint64_t now) {
    if (std::holds_alternative<Closed>(phase_)) {
        return fail(ErrorKind::State, "session closed");
    }
    auto parsed = msg::parse_to_device(raw);
    if (!parsed) {
        return fail(parsed.error());
    }
    if (auto* hello = std::get_if<msg::ClientHello>(&*parsed)) {
        if (!std::holds_alternative<AwaitHello>(phase_)) {
            return fail(ErrorKind::Protocol, "only one hello per connection");
        }
        return on_hello(raw, hello->v, hello->share, store, now);
    }
    if (auto* c = std::get_if<msg::Confirm>(&*parsed)) {
        if (!std::holds_alternative<AwaitConfirm>(phase_)) {
            return fail(ErrorKind::Protocol, "unexpected confirm");
        }
        return on_confirm(raw, c->confirm, store, now);
    }
    const auto& rec = std::get<msg::Record>(*parsed);
    auto* ready = std::get_if<Ready>(&phase_);
    if (ready == nullptr) {
        return fail(ErrorKind::Protocol, "encrypted record before the setup code was confirmed");
    }
    auto& chan = ready->chan;
    auto pt = chan.open(rec.n, rec.iv, rec.ct);
    if (!pt) {
        return fail(pt.error());
    }
    auto inner = msg::parse_inner(*pt);
    if (!inner) {
        return fail(inner.error());
    }
    std::vector<DeviceEvent> out;
    if (std::holds_alternative<msg::Scan>(*inner)) {
        out.emplace_back(RequestEvent{ScanRequest{}});
    } else if (std::holds_alternative<msg::GetResult>(*inner)) {
        out.emplace_back(RequestEvent{GetResultRequest{}});
    } else if (std::holds_alternative<msg::Finish>(*inner)) {
        out.emplace_back(RequestEvent{FinishRequest{}});
    } else if (auto* sw = std::get_if<msg::SetWifi>(&*inner)) {
        if (auto ok = sw->creds.validate(); !ok) {
            auto rec_err = chan.seal(msg::inner_error("bad_request", std::nullopt, ok.error().message()));
            if (!rec_err) {
                return fail(rec_err.error());
            }
            out.emplace_back(SendEvent{std::move(*rec_err)});
        } else {
            out.emplace_back(RequestEvent{SetWifiRequest{std::move(sw->creds)}});
        }
    } else {
        return fail(ErrorKind::Protocol, "unexpected request");
    }
    return out;
}

Result<std::vector<DeviceEvent>> DeviceSession::on_hello(ByteView m1, std::uint64_t v, ByteView share_p,
                                                         AttemptStore& store, std::uint64_t now) {
    if (v != kProtocolVersion) {
        return fail(ErrorKind::Version, "unsupported protocol version " + std::to_string(v));
    }
    auto loaded = store.load();
    if (!loaded) {
        // Fail closed: without a trustworthy counter, never reveal confirmV.
        return fail(ErrorKind::Protocol, "cannot read attempt counter: " + loaded.error().message());
    }
    AttemptState state = *loaded;
    now = std::max(now, state.last_seen);
    if (now < state.locked_until) {
        phase_ = Closed{};
        std::vector<DeviceEvent> out;
        out.emplace_back(SendEvent{msg::plain_error("locked_out", state.locked_until - now)});
        out.emplace_back(CloseEvent{"locked out"});
        return out;
    }

    const spake2plus::Params params = spake2plus::keymaker_params(id_->device_id);
    auto reply = fixed_y_ ? spake2plus::respond_with_scalar(id_->verifier, params, share_p, fixed_y_->bytes)
                          : spake2plus::respond(id_->verifier, params, share_p);
    if (!reply) {
        return fail(reply.error());
    }

    // M3 carries confirmV, which lets the peer test exactly one guess. Count
    // that guess durably *before* sending it (PROTOCOL §6); a correct confirm
    // in M4 resets the counter. Disconnecting instead still costs the attempt.
    state.last_seen = now;
    state.failures = state.failures == std::numeric_limits<std::uint32_t>::max() ? state.failures : state.failures + 1;
    if (state.failures >= kMaxFreeAttempts) {
        state.locked_until = now + lock_seconds(state.failures); // applies to the next connection
    }
    if (auto saved = store.save(state); !saved) {
        // Fail closed: never reveal confirmV without the attempt on disk.
        return fail(ErrorKind::Protocol, "cannot persist attempt counter: " + saved.error().message());
    }

    Bytes m2 = msg::server_hello(id_->device_id, reply->share_v, id_->cert_der);
    const crypto::Hash th2 = crypto::transcript_hash("device-auth", {m1, m2});
    Bytes m3 = msg::device_auth(crypto::sign(id_->signing_key, th2), reply->keys.confirm_v);
    std::vector<DeviceEvent> out;
    out.emplace_back(SendEvent{m2});
    out.emplace_back(SendEvent{m3});
    phase_ = AwaitConfirm{
        .keys = std::move(reply->keys), .m1 = Bytes(m1.begin(), m1.end()), .m2 = std::move(m2), .m3 = std::move(m3)};
    return out;
}

Result<std::vector<DeviceEvent>> DeviceSession::on_confirm(ByteView m4, ByteView confirm_p, AttemptStore& store,
                                                           std::uint64_t now) {
    auto& phase = std::get<AwaitConfirm>(phase_);
    auto loaded = store.load();
    if (!loaded) {
        return fail(ErrorKind::Protocol, "cannot read attempt counter: " + loaded.error().message());
    }
    AttemptState state = *loaded;
    now = std::max(now, state.last_seen);

    if (!crypto::equal_ct(confirm_p, phase.keys.confirm_p)) {
        // Wrong code. The attempt was already counted when M3 went out.
        const std::uint32_t left = state.failures >= kMaxFreeAttempts ? 0 : kMaxFreeAttempts - state.failures;
        phase_ = Closed{};
        std::vector<DeviceEvent> out;
        out.emplace_back(SendEvent{msg::plain_error("auth_failed", std::nullopt, left)});
        out.emplace_back(CloseEvent{"wrong setup code"});
        return out;
    }

    state.failures = 0;
    state.locked_until = 0;
    state.last_seen = now;
    if (auto saved = store.save(state); !saved) {
        return fail(ErrorKind::Protocol, "cannot persist attempt counter: " + saved.error().message());
    }
    const crypto::Hash th = crypto::transcript_hash("session", {phase.m1, phase.m2, phase.m3, m4});
    crypto::SecureChannel chan(crypto::SessionKeys::derive(phase.keys.k_shared, th), th, true);
    auto ok = chan.seal(msg::inner_simple("auth_ok"));
    if (!ok) {
        return fail(ok.error());
    }
    phase_ = Ready{std::move(chan)}; // `phase` must not be used after this line
    std::vector<DeviceEvent> out;
    out.emplace_back(SendEvent{std::move(*ok)});
    return out;
}

Result<crypto::SecureChannel*> DeviceSession::ready_channel() {
    if (auto* r = std::get_if<Ready>(&phase_)) {
        return &r->chan;
    }
    return fail(ErrorKind::State, "not authenticated");
}

Result<Bytes> DeviceSession::reply_networks(const std::vector<Network>& networks) {
    auto chan = ready_channel();
    if (!chan) {
        return fail(chan.error());
    }
    return (*chan)->seal(msg::inner_networks(networks));
}

Result<Bytes> DeviceSession::reply_status(std::string_view state) {
    auto chan = ready_channel();
    if (!chan) {
        return fail(chan.error());
    }
    return (*chan)->seal(msg::inner_status(state));
}

Result<Bytes> DeviceSession::reply_result(const ResultBody& body) {
    auto chan = ready_channel();
    if (!chan) {
        return fail(chan.error());
    }
    const Bytes body_bytes = body.to_json();
    const crypto::Hash digest = crypto::result_digest((*chan)->transcript_hash(), body_bytes);
    const Bytes sig = crypto::sign(id_->signing_key, digest);
    return (*chan)->seal(msg::inner_result(body_bytes, sig));
}

Result<Bytes> DeviceSession::reply_bye() {
    auto chan = ready_channel();
    if (!chan) {
        return fail(chan.error());
    }
    auto out = (*chan)->seal(msg::inner_simple("bye"));
    phase_ = Closed{}; // the session ends whether or not "bye" could be sealed
    return out;
}

Result<Bytes> DeviceSession::reply_error(std::string_view code, std::string_view message) {
    auto chan = ready_channel();
    if (!chan) {
        return fail(chan.error());
    }
    return (*chan)->seal(msg::inner_error(code, std::nullopt, message));
}

} // namespace keymaker::device
