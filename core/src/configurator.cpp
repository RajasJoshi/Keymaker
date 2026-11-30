#include "keymaker/configurator.hpp"

#include "keymaker/constants.hpp"
#include "keymaker/msg.hpp"

namespace keymaker::configurator {

Result<ResultBody> verify_receipt(const cert::TrustAnchor& anchor, ByteView cert_der, const crypto::Hash& th,
                                  ByteView body_bytes, ByteView sig_der, std::string_view device_id,
                                  std::uint64_t now_unix) {
    auto dev = cert::verify_device_cert(anchor, cert_der, device_id, device_id, now_unix);
    if (!dev) {
        return fail(dev.error());
    }
    if (!crypto::verify(dev->key, crypto::result_digest(th, body_bytes), sig_der)) {
        return fail(ErrorKind::BadSignature, "device signature invalid");
    }
    auto body = ResultBody::from_json(body_bytes);
    if (!body) {
        return fail(body.error());
    }
    if (body->device_id != device_id) {
        return fail(ErrorKind::Protocol, "result is for a different device");
    }
    return body;
}

ConfiguratorSession::ConfiguratorSession(cert::TrustAnchor anchor, std::string device_id, std::uint64_t now,
                                         spake2plus::Prover prover, Bytes m1)
    : anchor_(std::move(anchor)), device_id_(std::move(device_id)), now_(now), prover_(std::move(prover)),
      m1_(std::move(m1)) {}

std::pair<ConfiguratorSession, Bytes> ConfiguratorSession::start(cert::TrustAnchor anchor, const Label& label,
                                                                 std::uint64_t now_unix) {
    const spake2plus::ProverSecrets secrets = spake2plus::derive_secrets(label.setup_code, label.device_id);
    // Cannot fail: no fixed scalar, and the label's ID was validated by Label.
    return std::move(*start(std::move(anchor), label.device_id, secrets, now_unix));
}

Result<std::pair<ConfiguratorSession, Bytes>> ConfiguratorSession::start(cert::TrustAnchor anchor,
                                                                         std::string device_id,
                                                                         const spake2plus::ProverSecrets& secrets,
                                                                         std::uint64_t now_unix, ByteView fixed_x) {
    if (!is_valid_device_id(device_id)) {
        return fail(ErrorKind::Invalid, "device id must be 6 uppercase hex characters");
    }
    spake2plus::Params params = spake2plus::keymaker_params(device_id);
    auto prover = fixed_x.empty() ? Result<spake2plus::Prover>(spake2plus::Prover::start(secrets, std::move(params)))
                                  : spake2plus::Prover::start_with_scalar(secrets, std::move(params), fixed_x);
    if (!prover) {
        return fail(prover.error());
    }
    Bytes m1 = msg::client_hello(prover->share());
    ConfiguratorSession s(std::move(anchor), std::move(device_id), now_unix, std::move(*prover), m1);
    return std::pair<ConfiguratorSession, Bytes>{std::move(s), std::move(m1)};
}

const cert::VerifiedDevice* ConfiguratorSession::device() const noexcept {
    if (const auto* p = std::get_if<AwaitDeviceAuth>(&phase_)) {
        return &p->device;
    }
    if (const auto* p = std::get_if<AwaitAuthOk>(&phase_)) {
        return &p->device;
    }
    if (const auto* p = std::get_if<Ready>(&phase_)) {
        return &p->device;
    }
    return nullptr;
}

bool ConfiguratorSession::is_authenticated() const noexcept {
    return std::holds_alternative<Ready>(phase_);
}

Result<ConfigEvent> ConfiguratorSession::handle(ByteView raw) {
    auto r = handle_inner(raw);
    if (!r) {
        phase_ = Closed{};
    }
    return r;
}

Result<ConfigEvent> ConfiguratorSession::handle_inner(ByteView raw) {
    if (std::holds_alternative<Closed>(phase_)) {
        return fail(ErrorKind::State, "session closed");
    }
    auto parsed = msg::parse_to_configurator(raw);
    if (!parsed) {
        return fail(parsed.error());
    }

    if (auto* e = std::get_if<msg::PlainError>(&*parsed)) {
        // Plaintext errors are only legitimate before the channel is open: the
        // device has no keys until it has checked M4 (auth_failed arrives in
        // AwaitAuthOk). After auth_ok the device sends errors inside records,
        // so a plaintext one could have been injected by anyone on the radio
        // path (a fake "locked_out", say). PROTOCOL §8.
        if (std::holds_alternative<Ready>(phase_)) {
            return fail(ErrorKind::Protocol, "plaintext error after the channel was encrypted");
        }
        phase_ = Closed{};
        return DeviceErrorEvent{.code = std::move(e->code),
                                .message = std::nullopt,
                                .attempts_left = e->attempts_left,
                                .retry_after = e->retry_after};
    }

    if (auto* hello = std::get_if<msg::ServerHello>(&*parsed)) {
        if (!std::holds_alternative<AwaitHello>(phase_)) {
            return fail(ErrorKind::Protocol, "unexpected hello");
        }
        if (hello->v != kProtocolVersion) {
            return fail(ErrorKind::Version, "unsupported protocol version " + std::to_string(hello->v));
        }
        // Verify the certificate immediately, before anything else happens.
        auto dev = cert::verify_device_cert(anchor_, hello->cert, hello->device_id, device_id_, now_);
        if (!dev) {
            return fail(dev.error());
        }
        auto keys = prover_.finish(hello->share); // rejects invalid points
        if (!keys) {
            return fail(keys.error());
        }
        phase_ =
            AwaitDeviceAuth{.m2 = Bytes(raw.begin(), raw.end()), .device = std::move(*dev), .keys = std::move(*keys)};
        return Pending{};
    }

    if (auto* da = std::get_if<msg::DeviceAuth>(&*parsed)) {
        auto* st = std::get_if<AwaitDeviceAuth>(&phase_);
        if (st == nullptr) {
            return fail(ErrorKind::Protocol, "unexpected device_auth");
        }
        // 1. A genuine Teton compute signed this handshake.
        const crypto::Hash th2 = crypto::transcript_hash("device-auth", {m1_, st->m2});
        if (!crypto::verify(st->device.key, th2, da->sig)) {
            return fail(ErrorKind::BadSignature, "device signature invalid");
        }
        // 2. It also knows the setup code (SPAKE2+ confirmV).
        if (!crypto::equal_ct(da->confirm, st->keys.confirm_v)) {
            return fail(ErrorKind::WrongCode, "the setup code does not match this compute");
        }
        Bytes m4 = msg::confirm(st->keys.confirm_p);
        const crypto::Hash th = crypto::transcript_hash("session", {m1_, st->m2, raw, m4});
        crypto::SecureChannel chan(crypto::SessionKeys::derive(st->keys.k_shared, th), th, false);
        cert::VerifiedDevice device = std::move(st->device);
        phase_ = AwaitAuthOk{.chan = std::move(chan), .device = std::move(device)}; // `st` is dangling after this line
        return SendBytes{std::move(m4)};
    }

    const auto& rec = std::get<msg::Record>(*parsed);
    return on_record(rec.n, rec.iv, rec.ct);
}

Result<ConfigEvent> ConfiguratorSession::on_record(std::uint64_t n, std::string_view iv, std::string_view ct) {
    crypto::SecureChannel* chan = nullptr;
    bool ready = false;
    if (auto* a = std::get_if<AwaitAuthOk>(&phase_)) {
        chan = &a->chan;
    } else if (auto* r = std::get_if<Ready>(&phase_)) {
        chan = &r->chan;
        ready = true;
    } else {
        return fail(ErrorKind::Protocol, "encrypted record before handshake");
    }
    const crypto::Hash th = chan->transcript_hash();
    auto pt = chan->open(n, iv, ct);
    if (!pt) {
        return fail(pt.error());
    }
    auto inner = msg::parse_inner(*pt);
    if (!inner) {
        return fail(inner.error());
    }

    if (std::holds_alternative<msg::AuthOk>(*inner) && !ready) {
        auto& a = std::get<AwaitAuthOk>(phase_);
        Ready next{.chan = std::move(a.chan), .device = std::move(a.device)};
        phase_ = std::move(next); // `chan` / `a` are dangling after this line
        return Authenticated{};
    }
    if (auto* e = std::get_if<msg::InnerError>(&*inner)) {
        // PROTOCOL §7.5: only bad_request leaves the session open (the request
        // can be corrected and resent). Every other code ends it.
        // bad_request and no_result (PROTOCOL §7.5) leave the session open.
        if (!ready || (e->code != "bad_request" && e->code != "no_result")) {
            phase_ = Closed{};
        }
        return DeviceErrorEvent{.code = std::move(e->code),
                                .message = std::move(e->message),
                                .attempts_left = e->attempts_left,
                                .retry_after = std::nullopt};
    }
    if (!ready) {
        return fail(ErrorKind::Protocol, "unexpected message before auth_ok");
    }
    if (auto* nets = std::get_if<msg::Networks>(&*inner)) {
        return NetworksEvent{std::move(nets->networks)};
    }
    if (auto* s = std::get_if<msg::StatusUpdate>(&*inner)) {
        return StatusEvent{std::move(s->state)};
    }
    if (auto* res = std::get_if<msg::ResultMsg>(&*inner)) {
        const auto& device = std::get<Ready>(phase_).device;
        if (!crypto::verify(device.key, crypto::result_digest(th, res->body), res->sig)) {
            return fail(ErrorKind::BadSignature, "device signature invalid");
        }
        auto body = ResultBody::from_json(res->body);
        if (!body) {
            return fail(body.error());
        }
        if (body->device_id != device.device_id) {
            return fail(ErrorKind::Protocol, "result is for a different device");
        }
        return ResultEvent{SignedResult{.body = std::move(*body),
                                        .body_bytes = std::move(res->body),
                                        .sig_der = std::move(res->sig),
                                        .transcript_hash = th,
                                        .cert_der = device.cert_der}};
    }
    if (std::holds_alternative<msg::Bye>(*inner)) {
        phase_ = Closed{};
        return ByeEvent{};
    }
    return fail(ErrorKind::Protocol, "unexpected message from device");
}

Result<crypto::SecureChannel*> ConfiguratorSession::ready_channel() {
    if (auto* r = std::get_if<Ready>(&phase_)) {
        return &r->chan;
    }
    return fail(ErrorKind::State, "setup code not accepted yet");
}

Result<Bytes> ConfiguratorSession::request_get_result() {
    auto chan = ready_channel();
    if (!chan) {
        return fail(chan.error());
    }
    return (*chan)->seal(msg::inner_simple("get_result"));
}

Result<Bytes> ConfiguratorSession::request_scan() {
    auto chan = ready_channel();
    if (!chan) {
        return fail(chan.error());
    }
    return (*chan)->seal(msg::inner_simple("scan"));
}

Result<Bytes> ConfiguratorSession::request_set_wifi(const WifiCredentials& creds) {
    if (auto ok = creds.validate(); !ok) {
        return fail(ok.error());
    }
    if (!is_supported(creds.security)) {
        return fail(ErrorKind::Invalid, "enterprise and WEP networks are not supported");
    }
    auto chan = ready_channel();
    if (!chan) {
        return fail(chan.error());
    }
    const SecureBytes json = msg::inner_set_wifi(creds); // wiped when it goes out of scope
    return (*chan)->seal(json);
}

Result<Bytes> ConfiguratorSession::request_finish() {
    auto chan = ready_channel();
    if (!chan) {
        return fail(chan.error());
    }
    return (*chan)->seal(msg::inner_simple("finish"));
}

} // namespace keymaker::configurator
