// Full sessions between the two state machines, in memory, through real
// chunking. Covers the normal flow and every attack the design must stop.

#include "helpers.hpp"
#include "keymaker/chunk.hpp"
#include "keymaker/configurator.hpp"
#include "keymaker/crypto.hpp"
#include "keymaker/label.hpp"
#include "keymaker/msg.hpp"
#include "keymaker/profile.hpp"

#include <gtest/gtest.h>
#include <variant>

using namespace keymaker;
using namespace keymaker::test;
using configurator::ConfigEvent;
using configurator::ConfiguratorSession;
using device::DeviceEvent;
using device::DeviceSession;
using device::MemoryAttemptStore;

namespace {

constexpr std::size_t kMtu = 23; // worst case: smallest BLE MTU, many chunks

Label label(std::string_view code) {
    return Label::make("3F9A2C", code).value();
}

WifiCredentials creds(std::string_view psk) {
    return WifiCredentials{std::string(kSsid), Secret(psk), Security::Wpa2, false, std::string("GB")};
}

/// Everything that crossed the simulated air, chunk by chunk.
struct Air {
    std::vector<Bytes> chunks;

    Bytes carry(ByteView msg) {
        chunk::Reassembler r;
        std::optional<Bytes> out;
        for (const Bytes& c : chunk::split(msg, kMtu).value()) {
            chunks.push_back(c);
            if (auto m = r.push(c).value()) {
                out = std::move(m);
            }
        }
        return out.value();
    }
    /// Search the concatenated payloads, so a secret split across chunks is still found.
    [[nodiscard]] bool contains(std::string_view needle) const {
        Bytes all;
        for (const Bytes& c : chunks) {
            all.insert(all.end(), c.begin() + 1, c.end());
        }
        return test::contains(all, needle);
    }
};

std::vector<Bytes> sends(const std::vector<DeviceEvent>& events) {
    std::vector<Bytes> out;
    for (const auto& e : events) {
        if (const auto* s = std::get_if<device::SendEvent>(&e)) {
            out.push_back(s->bytes);
        }
    }
    return out;
}

/// Run the handshake; returns the configurator's event after the device's
/// answer to M4 (Authenticated or a DeviceErrorEvent), or the configurator's
/// error (e.g. WrongCode, when the device's SPAKE2+ confirmation does not match).
Result<ConfigEvent> handshake(ConfiguratorSession& cfg, ByteView m1, DeviceSession& dev, device::AttemptStore& store,
                              std::uint64_t now, Air& air) {
    ConfigEvent last = configurator::Pending{};
    for (const Bytes& m : sends(dev.handle(air.carry(m1), store, now))) {
        auto ev = cfg.handle(air.carry(m));
        if (!ev) {
            return ev;
        }
        last = std::move(*ev);
    }
    const auto* auth = std::get_if<configurator::SendBytes>(&last);
    if (auth == nullptr) {
        return last;
    }
    const auto reply = sends(dev.handle(air.carry(auth->bytes), store, now));
    return cfg.handle(air.carry(reply.at(0)));
}

/// Act like a compute whose network accepts only kPsk.
std::vector<Bytes> compute_answer(DeviceSession& dev, device::Request& req) {
    if (std::holds_alternative<device::ScanRequest>(req)) {
        return {dev.reply_networks({Network{std::string(kSsid), 84, Security::Wpa2}}).value()};
    }
    if (auto* sw = std::get_if<device::SetWifiRequest>(&req)) {
        const bool ok = sw->creds.psk.view() == kPsk;
        ResultBody body;
        body.ok = ok;
        body.device_id = "3F9A2C";
        body.ssid = sw->creds.ssid;
        if (ok) {
            body.ip = "192.168.50.23";
            body.gateway = "192.168.50.1";
            body.gateway_reachable = true;
        } else {
            body.reason = FailureReason::WrongPassword;
        }
        body.boot_id = "test-boot";
        body.uptime_s = 42;
        return {dev.reply_status("connecting").value(), dev.reply_result(body).value()};
    }
    return {dev.reply_bye().value()};
}

std::vector<ConfigEvent> round_trip(ConfiguratorSession& cfg, const Bytes& req, DeviceSession& dev,
                                    device::AttemptStore& store, Air& air) {
    std::vector<Bytes> answers;
    for (auto& e : dev.handle(air.carry(req), store, kNow)) {
        if (auto* r = std::get_if<device::RequestEvent>(&e)) {
            for (Bytes& b : compute_answer(dev, r->request)) {
                answers.push_back(std::move(b));
            }
        } else if (auto* s = std::get_if<device::SendEvent>(&e)) {
            answers.push_back(s->bytes);
        } else {
            ADD_FAILURE() << "device closed: " << std::get<device::CloseEvent>(e).reason;
        }
    }
    std::vector<ConfigEvent> out;
    for (const Bytes& a : answers) {
        out.push_back(cfg.handle(air.carry(a)).value());
    }
    return out;
}

/// First device messages (M2, M3) for a configurator expecting Teton-3F9A2C.
struct FirstMessages {
    ConfiguratorSession cfg;
    std::vector<Bytes> out;
    Air air;
};
FirstMessages first_device_messages(const std::shared_ptr<const device::DeviceIdentity>& id) {
    Air air;
    auto [cfg, m1] = ConfiguratorSession::start(anchor(), label(kCode), kNow);
    DeviceSession dev(id);
    MemoryAttemptStore store;
    auto out = sends(dev.handle(air.carry(m1), store, kNow));
    return {std::move(cfg), std::move(out), std::move(air)};
}

bool closed_with(const std::vector<DeviceEvent>& ev, std::string_view needle) {
    if (ev.empty()) {
        return false;
    }
    const auto* c = std::get_if<device::CloseEvent>(&ev.back());
    return c != nullptr && c->reason.find(needle) != std::string::npos;
}

ConfiguratorSession authenticated(DeviceSession& dev, MemoryAttemptStore& store) {
    Air air;
    auto [cfg, m1] = ConfiguratorSession::start(anchor(), label(kCode), kNow);
    EXPECT_TRUE(std::holds_alternative<configurator::Authenticated>(handshake(cfg, m1, dev, store, kNow, air).value()));
    return std::move(cfg);
}

} // namespace

// ------------------------------------------------------------------ normal flow

TEST(Session, FullProvisioningWithRetryAndNoPlaintextOnAir) {
    MemoryAttemptStore store;
    Air air;
    auto [cfg, m1] = ConfiguratorSession::start(anchor(), label(kCode), kNow);
    DeviceSession dev(genuine());

    ASSERT_TRUE(std::holds_alternative<configurator::Authenticated>(handshake(cfg, m1, dev, store, kNow, air).value()));
    EXPECT_EQ(cfg.device()->device_id, "3F9A2C");

    auto ev = round_trip(cfg, cfg.request_scan().value(), dev, store, air);
    EXPECT_EQ(std::get<configurator::NetworksEvent>(ev.at(0)).networks.at(0).ssid, kSsid);

    // Wrong Wi-Fi password: signed failure, the session stays open for a retry.
    ev = round_trip(cfg, cfg.request_set_wifi(creds("not-the-password")).value(), dev, store, air);
    EXPECT_EQ(std::get<configurator::StatusEvent>(ev.at(0)).state, "connecting");
    const auto& bad = std::get<configurator::ResultEvent>(ev.at(1)).result;
    EXPECT_FALSE(bad.body.ok);
    EXPECT_EQ(bad.body.reason, FailureReason::WrongPassword);

    ev = round_trip(cfg, cfg.request_set_wifi(creds(kPsk)).value(), dev, store, air);
    const auto& good = std::get<configurator::ResultEvent>(ev.at(1)).result;
    EXPECT_TRUE(good.body.ok);
    EXPECT_EQ(good.body.ip, std::optional<std::string>("192.168.50.23"));
    // The receipt re-verifies offline.
    const auto body = configurator::verify_receipt(anchor(), good.cert_der, good.transcript_hash, good.body_bytes,
                                                   good.sig_der, "3F9A2C", kNow);
    ASSERT_TRUE(body.has_value());
    EXPECT_TRUE(body->ok);

    ev = round_trip(cfg, cfg.request_finish().value(), dev, store, air);
    EXPECT_TRUE(std::holds_alternative<configurator::ByeEvent>(ev.at(0)));
    EXPECT_TRUE(dev.is_closed());

    // Nothing secret ever crossed the air in clear.
    EXPECT_FALSE(air.contains(kPsk));
    EXPECT_FALSE(air.contains("not-the-password"));
    EXPECT_FALSE(air.contains(kCode));
    EXPECT_FALSE(air.contains(kSsid)) << "even the network name is encrypted";
    EXPECT_TRUE(air.contains(R"("t":"enc")"));
    EXPECT_EQ(store.state.failures, 0U);
}

TEST(Session, RequestsRefusedBeforeSetupCodeAccepted) {
    auto [cfg, m1] = ConfiguratorSession::start(anchor(), label(kCode), kNow);
    EXPECT_EQ(cfg.request_scan().error().kind(), ErrorKind::State);
    EXPECT_EQ(cfg.request_set_wifi(creds(kPsk)).error().kind(), ErrorKind::State);
}

// ------------------------------------------------------------------ setup code

TEST(Session, WrongSetupCodeIsDetectedByTheConfiguratorAndCounted) {
    MemoryAttemptStore store;
    Air air;
    auto [cfg, m1] = ConfiguratorSession::start(anchor(), label("0000000000"), kNow);
    DeviceSession dev(genuine());
    const auto r = handshake(cfg, m1, dev, store, kNow, air);
    ASSERT_FALSE(r.has_value());
    EXPECT_EQ(r.error().kind(), ErrorKind::WrongCode) << "the compute's confirmV does not match our code";
    EXPECT_EQ(store.state.failures, 1U) << "counted when the compute answered, before anything else";
    EXPECT_FALSE(air.contains(R"("t":"confirm")")) << "configurator never sends M4";
    EXPECT_FALSE(air.contains(R"("t":"enc")")) << "no keys, nothing encrypted";
    EXPECT_FALSE(cfg.request_set_wifi(creds(kPsk)).has_value());
}

TEST(Session, ComputeRejectsAWrongConfirmationAndReportsAttemptsLeft) {
    // A configurator that does not know the code can still send *something* as M4.
    MemoryAttemptStore store;
    auto [cfg, m1] = ConfiguratorSession::start(anchor(), label("0000000000"), kNow);
    DeviceSession dev(genuine());
    ASSERT_EQ(sends(dev.handle(m1, store, kNow)).size(), 2U);
    const std::string bogus = R"({"t":"confirm","confirm":")" + base64::encode(Bytes(32, 0xAB)) + R"("})";
    const auto ev = dev.handle(as_bytes(bogus), store, kNow);
    EXPECT_EQ(std::get<device::SendEvent>(ev.at(0)).bytes,
              to_bytes(R"({"t":"error","code":"auth_failed","attempts_left":4})"));
    EXPECT_TRUE(closed_with(ev, "wrong setup code"));
    EXPECT_EQ(store.state.failures, 1U);
}

TEST(Session, AbandonedHandshakeStillCostsAnAttempt) {
    // Taking confirmV and disconnecting must not give free guesses.
    MemoryAttemptStore store;
    for (int i = 0; i < 3; ++i) {
        auto [cfg, m1] = ConfiguratorSession::start(anchor(), label("1111111111"), kNow);
        DeviceSession dev(genuine());
        (void)dev.handle(m1, store, kNow); // ... and walk away
    }
    EXPECT_EQ(store.state.failures, 3U);
}

TEST(Session, CorrectCodeIsRefusedWhenTheAttemptCounterCannotBeSaved) {
    // Fail closed: if the counter cannot be persisted, the code is not checked.
    struct BrokenStore final : device::AttemptStore {
        Result<device::AttemptState> load() override { return device::AttemptState{}; }
        keymaker::Status save(const device::AttemptState& /*state*/) override {
            return keymaker::fail(ErrorKind::Io, "disk full");
        }
    };
    BrokenStore store;
    Air air;
    auto [cfg, m1] = ConfiguratorSession::start(anchor(), label(kCode), kNow);
    DeviceSession dev(genuine());
    const auto r = handshake(cfg, m1, dev, store, kNow, air);
    EXPECT_FALSE(r.has_value() && std::holds_alternative<configurator::Authenticated>(*r));
    EXPECT_TRUE(dev.is_closed());
    EXPECT_FALSE(air.contains(R"("t":"device_auth")")) << "confirmV is never revealed";
}

TEST(Session, CorrectCodeIsRefusedWhenTheAttemptCounterCannotBeRead) {
    // A damaged counter file must not read as "no failures yet": that would
    // turn corrupting the file into unlimited guesses. Fail closed instead.
    struct DamagedStore final : device::AttemptStore {
        Result<device::AttemptState> load() override { return keymaker::fail(ErrorKind::Io, "attempts.json: invalid"); }
        keymaker::Status save(const device::AttemptState& /*state*/) override { return {}; }
    };
    DamagedStore store;
    Air air;
    auto [cfg, m1] = ConfiguratorSession::start(anchor(), label(kCode), kNow);
    DeviceSession dev(genuine());
    const auto r = handshake(cfg, m1, dev, store, kNow, air);
    EXPECT_FALSE(r.has_value() && std::holds_alternative<configurator::Authenticated>(*r));
    EXPECT_TRUE(dev.is_closed());
    EXPECT_FALSE(air.contains(R"("t":"device_auth")")) << "confirmV is never revealed";
}

TEST(Session, LockoutAfterFiveFailuresPersistsAndDoubles) {
    const auto id = genuine();
    MemoryAttemptStore store; // the same store across sessions == across reboots
    auto attempt = [&](std::string_view code, std::uint64_t now) {
        Air air;
        auto [cfg, m1] = ConfiguratorSession::start(anchor(), label(code), now);
        DeviceSession dev(id);
        return handshake(cfg, m1, dev, store, now, air);
    };
    for (std::uint32_t i = 1; i <= 5; ++i) {
        const auto r = attempt("0000000000", kNow);
        EXPECT_EQ(r.error().kind(), ErrorKind::WrongCode);
        EXPECT_EQ(store.state.failures, i);
    }
    // 6th try, even with the right code: locked for 30 s.
    auto ev = attempt(kCode, kNow + 1).value();
    EXPECT_EQ(std::get<configurator::DeviceErrorEvent>(ev).code, "locked_out");
    EXPECT_EQ(std::get<configurator::DeviceErrorEvent>(ev).retry_after, std::optional<std::uint64_t>(29));
    // The clock going backwards does not shorten the lock.
    ev = attempt(kCode, kNow - 1000).value();
    EXPECT_EQ(std::get<configurator::DeviceErrorEvent>(ev).code, "locked_out");
    // After the lock, another wrong code locks for 60 s.
    const std::uint64_t t = kNow + 31;
    EXPECT_EQ(attempt("0000000000", t).error().kind(), ErrorKind::WrongCode);
    EXPECT_EQ(store.state.locked_until, t + 60);
    // Then the right code works and resets the counter.
    EXPECT_TRUE(std::holds_alternative<configurator::Authenticated>(attempt(kCode, t + 61).value()));
    EXPECT_EQ(store.state, (device::AttemptState{0, 0, t + 61}));
}

// ------------------------------------------------------------------ fake devices

TEST(Session, RogueCaDeviceIsRejectedBeforeAnythingSecretIsSent) {
    auto f =
        first_device_messages(identity("3F9A2C", "tests/fixtures/rogue-device.crt", "tests/fixtures/rogue-device.key"));
    const auto r = f.cfg.handle(f.out.at(0));
    ASSERT_FALSE(r.has_value());
    EXPECT_EQ(r.error().kind(), ErrorKind::Certificate);
    EXPECT_NE(r.error().message().find("trusted Teton CA"), std::string::npos);
    EXPECT_FALSE(f.cfg.request_scan().has_value()) << "session is dead after the rejection";
    // The configurator only ever sent M1: no confirmation, no encrypted record.
    EXPECT_FALSE(f.air.contains(R"("enc")"));
    EXPECT_FALSE(f.air.contains(R"("t":"confirm")"));
}

TEST(Session, GenuineCertificateForAnotherDeviceIsRejected) {
    auto f =
        first_device_messages(identity("AAAAAA", "tests/fixtures/other-device.crt", "tests/fixtures/other-device.key"));
    const auto r = f.cfg.handle(f.out.at(0));
    ASSERT_FALSE(r.has_value());
    EXPECT_EQ(r.error().kind(), ErrorKind::WrongDevice);
    EXPECT_NE(r.error().message().find("label says 3F9A2C, device says AAAAAA"), std::string::npos);
}

TEST(Session, DeviceClaimingAnIdItsCertificateDoesNotNameIsRejected) {
    auto f =
        first_device_messages(identity("3F9A2C", "tests/fixtures/other-device.crt", "tests/fixtures/other-device.key"));
    const auto r = f.cfg.handle(f.out.at(0));
    ASSERT_FALSE(r.has_value());
    EXPECT_NE(r.error().message().find("not issued to Teton-3F9A2C"), std::string::npos);
}

TEST(Session, CaFlaggedCertificateIsRejected) {
    auto f = first_device_messages(
        identity("3F9A2C", "tests/fixtures/ca-flag-device.crt", "tests/fixtures/ca-flag-device.key"));
    const auto r = f.cfg.handle(f.out.at(0));
    ASSERT_FALSE(r.has_value());
    EXPECT_NE(r.error().message().find("CA certificate"), std::string::npos);
}

TEST(Session, CertificateWithAnUnknownCriticalExtensionIsRejected) {
    // Genuine demo-CA signature, right name, right profile, plus a critical
    // extension nobody understands (RFC 5280 §4.2: must be rejected).
    auto f = first_device_messages(
        identity("3F9A2C", "tests/fixtures/critical-ext-device.crt", "tests/fixtures/critical-ext-device.key"));
    const auto r = f.cfg.handle(f.out.at(0));
    ASSERT_FALSE(r.has_value());
    EXPECT_EQ(r.error().kind(), ErrorKind::Certificate);
    EXPECT_NE(r.error().message().find("unrecognised critical extension"), std::string::npos);
    EXPECT_FALSE(f.air.contains(R"("t":"confirm")"));
}

TEST(Session, CopiedCertificateWithoutThePrivateKeyIsRejected) {
    // An attacker replays the genuine certificate but signs with its own key.
    auto f = first_device_messages(
        forged_identity("3F9A2C", "tests/vectors/vector-device.crt", "tests/fixtures/rogue-device.key"));
    EXPECT_TRUE(std::holds_alternative<configurator::Pending>(f.cfg.handle(f.out.at(0)).value()));
    const auto r = f.cfg.handle(f.out.at(1));
    ASSERT_FALSE(r.has_value());
    EXPECT_EQ(r.error().kind(), ErrorKind::BadSignature);
    // And our own compute refuses to start with such a pair at all.
    EXPECT_FALSE(device::DeviceIdentity::from_pem("3F9A2C", read_file("tests/vectors/vector-device.crt"),
                                                  read_file("tests/fixtures/rogue-device.key"), record_for("3F9A2C")));
}

TEST(Session, RevokedCertificateIsRejected) {
    auto a = anchor();
    a.revoke("007e7e0001"); // case and leading zeros do not matter
    auto [cfg, m1] = ConfiguratorSession::start(std::move(a), label(kCode), kNow);
    DeviceSession dev(genuine());
    MemoryAttemptStore store;
    const auto out = sends(dev.handle(m1, store, kNow));
    const auto r = cfg.handle(out.at(0));
    ASSERT_FALSE(r.has_value());
    EXPECT_NE(r.error().message().find("revoked"), std::string::npos);
}

TEST(Session, ExpiredOrNotYetValidCertificateIsRejected) {
    for (const auto& [now, needle] : {std::pair<std::uint64_t, std::string_view>{1'700'000'000, "not valid yet"},
                                      std::pair<std::uint64_t, std::string_view>{2'200'000'000, "expired"}}) {
        auto [cfg, m1] = ConfiguratorSession::start(anchor(), label(kCode), now);
        DeviceSession dev(genuine());
        MemoryAttemptStore store;
        const auto out = sends(dev.handle(m1, store, now));
        const auto r = cfg.handle(out.at(0));
        ASSERT_FALSE(r.has_value());
        EXPECT_NE(r.error().message().find(needle), std::string::npos) << needle;
    }
}

// ------------------------------------------------------------------ man in the middle

TEST(Session, SwappedShareBreaksTheDeviceSignature) {
    auto f = first_device_messages(genuine());
    auto m2 = nlohmann::json::parse(as_chars(f.out.at(0)));
    m2["share"] = base64::encode(crypto::EcKey::generate().value().public_point()); // MITM's own point
    const std::string tampered = m2.dump();
    EXPECT_TRUE(std::holds_alternative<configurator::Pending>(f.cfg.handle(as_bytes(tampered)).value()));
    const auto r = f.cfg.handle(f.out.at(1));
    ASSERT_FALSE(r.has_value());
    EXPECT_EQ(r.error().kind(), ErrorKind::BadSignature);
}

// ------------------------------------------------------------------ errors

TEST(Session, PlaintextErrorAfterTheChannelIsOpenIsRejected) {
    // Anyone on the radio path can inject plaintext. Once auth_ok has arrived,
    // the real device sends errors only inside records (PROTOCOL §8), so a
    // plaintext "locked_out" is an attack and must not reach the technician.
    MemoryAttemptStore store;
    DeviceSession dev(genuine());
    auto cfg = authenticated(dev, store);
    const auto r = cfg.handle(msg::plain_error("locked_out", 3600));
    ASSERT_FALSE(r.has_value());
    EXPECT_EQ(r.error().kind(), ErrorKind::Protocol);
    EXPECT_FALSE(cfg.is_authenticated()) << "the session is closed";
    EXPECT_FALSE(cfg.request_scan().has_value());
}

TEST(Session, PlaintextErrorsBeforeTheChannelIsOpenAreReported) {
    // Before M2 (locked_out, version) and while waiting for auth_ok
    // (auth_failed) the device has no keys, so plaintext is the only option.
    auto [cfg, m1] = ConfiguratorSession::start(anchor(), label(kCode), kNow);
    const auto ev = cfg.handle(msg::plain_error("locked_out", 30)).value();
    EXPECT_EQ(std::get<configurator::DeviceErrorEvent>(ev).code, "locked_out");
    EXPECT_EQ(std::get<configurator::DeviceErrorEvent>(ev).retry_after, std::optional<std::uint64_t>(30));
    EXPECT_FALSE(cfg.handle(msg::plain_error("locked_out", 30)).has_value()) << "closed after the error";
}

TEST(Session, EncryptedBadRequestKeepsTheSessionOpenOtherErrorsCloseIt) {
    MemoryAttemptStore store;
    DeviceSession dev(genuine());
    auto cfg = authenticated(dev, store);

    // bad_request: the request can be corrected and resent (PROTOCOL §7.5).
    auto ev = cfg.handle(dev.reply_error("bad_request", "psk: must be 8-63 characters").value()).value();
    const auto& bad = std::get<configurator::DeviceErrorEvent>(ev);
    EXPECT_EQ(bad.code, "bad_request");
    EXPECT_EQ(bad.message, std::optional<std::string>("psk: must be 8-63 characters"));
    EXPECT_TRUE(cfg.is_authenticated());
    EXPECT_TRUE(cfg.request_scan().has_value());

    // protocol: the device is closing, so the configurator closes too.
    MemoryAttemptStore store2;
    DeviceSession dev2(genuine());
    auto cfg2 = authenticated(dev2, store2);
    ev = cfg2.handle(dev2.reply_error("protocol", "unexpected request").value()).value();
    EXPECT_EQ(std::get<configurator::DeviceErrorEvent>(ev).code, "protocol");
    EXPECT_FALSE(cfg2.is_authenticated());
}

// ------------------------------------------------------------------ record attacks

TEST(Session, ReplayedRecordIsRejected) {
    MemoryAttemptStore store;
    DeviceSession dev(genuine());
    auto cfg = authenticated(dev, store);
    const Bytes scan = cfg.request_scan().value();
    EXPECT_TRUE(std::holds_alternative<device::RequestEvent>(dev.handle(scan, store, kNow).at(0)));
    EXPECT_TRUE(closed_with(dev.handle(scan, store, kNow), "out of sequence"));
}

TEST(Session, TamperedRecordIsRejected) {
    MemoryAttemptStore store;
    DeviceSession dev(genuine());
    auto cfg = authenticated(dev, store);
    auto rec = nlohmann::json::parse(as_chars(cfg.request_set_wifi(creds(kPsk)).value()));
    Bytes ct = unb64(rec["ct"].get<std::string>());
    ct.at(5) ^= 0x01U;
    rec["ct"] = base64::encode(ct);
    const std::string tampered = rec.dump();
    EXPECT_TRUE(closed_with(dev.handle(as_bytes(tampered), store, kNow), "failed authentication"));
}

TEST(Session, ReflectedRecordDoesNotDecrypt) {
    crypto::Key k;
    k.bytes.fill(7);
    crypto::Hash th{};
    th.fill(9);
    const auto rec = crypto::seal_record(k, crypto::Direction::D2C, 1, th, as_bytes(R"({"t":"auth_ok"})"));
    EXPECT_FALSE(crypto::open_record(k, crypto::Direction::C2D, 1, th, rec.iv, rec.ct).has_value());
    EXPECT_FALSE(crypto::open_record(k, crypto::Direction::D2C, 1, crypto::Hash{}, rec.iv, rec.ct).has_value())
        << "bound to the session";
    EXPECT_FALSE(crypto::open_record(k, crypto::Direction::D2C, 2, th, rec.iv, rec.ct).has_value())
        << "bound to its counter";
    EXPECT_TRUE(crypto::open_record(k, crypto::Direction::D2C, 1, th, rec.iv, rec.ct).has_value());
}

TEST(Session, RecordIvComesFromOpenSslAndIsFreshEveryTime) {
    crypto::Key k;
    k.bytes.fill(7);
    const crypto::Hash th{};
    const auto pt = as_bytes(R"({"t":"scan"})");
    const auto a = crypto::seal_record(k, crypto::Direction::C2D, 1, th, pt);
    const auto b = crypto::seal_record(k, crypto::Direction::C2D, 1, th, pt);
    EXPECT_NE(a.iv, b.iv) << "96-bit IV from OpenSSL, never derived by us";
    EXPECT_NE(a.ct, b.ct);
    auto iv = a.iv;
    iv.at(0) ^= 0x01U;
    EXPECT_FALSE(crypto::open_record(k, crypto::Direction::C2D, 1, th, iv, a.ct).has_value()) << "IV is authenticated";
    EXPECT_FALSE(crypto::open_record(k, crypto::Direction::C2D, 1, th, ByteView(a.iv).first(8), a.ct).has_value());
}

TEST(Session, RecordsPerKeyAreLimited) {
    crypto::SessionKeys keys;
    keys.c2d.bytes.fill(1);
    keys.d2c.bytes.fill(2);
    const crypto::Hash th{};
    crypto::SecureChannel tx(keys, th, false);
    crypto::SecureChannel rx(keys, th, true);
    for (std::uint64_t i = 0; i < kMaxRecordsPerKey; ++i) {
        const Bytes rec = tx.seal(as_bytes(R"({"t":"scan"})")).value();
        const auto j = nlohmann::json::parse(as_chars(rec));
        ASSERT_TRUE(rx.open(j["n"].get<std::uint64_t>(), j["iv"].get<std::string>(), j["ct"].get<std::string>()));
    }
    const auto over = tx.seal(as_bytes(R"({"t":"scan"})"));
    ASSERT_FALSE(over.has_value());
    EXPECT_EQ(over.error().kind(), ErrorKind::Sequence);
    EXPECT_FALSE(rx.open(kMaxRecordsPerKey + 1, "AAAAAAAAAAAAAAAA", "AAAAAAAAAAAAAAAAAAAAAA==").has_value());
}

namespace {
/// Size of the first record a fresh channel produces for `inner`.
std::size_t first_record_size(ByteView inner) {
    crypto::SessionKeys keys;
    keys.c2d.bytes.fill(1);
    keys.d2c.bytes.fill(2);
    crypto::SecureChannel tx(keys, crypto::Hash{}, false);
    return tx.seal(inner).value().size();
}

std::size_t set_wifi_record_size(std::string ssid, std::string psk, Security sec) {
    const WifiCredentials c{std::move(ssid), Secret(psk), sec, false, std::string("GB")};
    EXPECT_TRUE(c.validate().has_value());
    return first_record_size(msg::inner_set_wifi(c));
}
} // namespace

TEST(Session, RecordPaddingHidesCredentialLength) {
    const std::size_t shortest = set_wifi_record_size("a", "12345678", Security::Wpa2);
    EXPECT_EQ(set_wifi_record_size(std::string(32, 'S'), std::string(63, 'p'), Security::Wpa2Wpa3), shortest);
    EXPECT_EQ(set_wifi_record_size(std::string(32, 'S'), std::string(64, 'a'), Security::Wpa2), shortest)
        << "64-hex-digit raw PSK";
    EXPECT_EQ(set_wifi_record_size(std::string(32, 'S'), std::string(128, 'p'), Security::Wpa3), shortest);
    // Boundary from PROTOCOL §5: up to 71 characters that JSON escapes still fit.
    const std::string ssid32 = std::string(8, '"') + std::string(24, 'S');
    EXPECT_EQ(set_wifi_record_size(ssid32, std::string(63, '\\'), Security::Wpa2Wpa3), shortest) << "71 escapes";
    const std::string ssid32b = std::string(9, '"') + std::string(23, 'S');
    EXPECT_GT(set_wifi_record_size(ssid32b, std::string(63, '\\'), Security::Wpa2Wpa3), shortest) << "72 escapes";
}

TEST(Session, RecordPaddingIsStrict) {
    for (const std::size_t len : {std::size_t{0}, std::size_t{1}, std::size_t{254}, std::size_t{255}, std::size_t{510},
                                  crypto::kMaxRecordInner}) {
        const Bytes m(len, 0x41);
        const auto p = crypto::pad_record(m);
        EXPECT_EQ(p.size() % kRecordPadBlock, 0U);
        EXPECT_LT(p.size() - (2 + len), kRecordPadBlock) << "smallest multiple";
        const auto back = crypto::unpad_record(p).value();
        EXPECT_EQ(Bytes(back.begin(), back.end()), m);
    }
    EXPECT_EQ(crypto::pad_record(Bytes(254, 0)).size(), 256U);
    EXPECT_EQ(crypto::pad_record(Bytes(255, 0)).size(), 512U);

    const auto rejects = [](const Bytes& padded, std::string_view why) {
        const auto r = crypto::unpad_record(padded);
        ASSERT_FALSE(r.has_value()) << why;
        EXPECT_EQ(r.error().kind(), ErrorKind::BadRecord) << why;
        EXPECT_NE(r.error().message().find(why), std::string::npos) << r.error().message();
    };
    rejects(Bytes{}, "whole number of blocks");
    rejects(Bytes(255, 0), "whole number of blocks");
    Bytes too_long(256, 0);
    too_long.at(0) = 0x00;
    too_long.at(1) = 0xFF; // claims 255 bytes in a 254-byte space
    rejects(too_long, "out of range");
    const auto valid = crypto::pad_record(as_bytes("{}"));
    Bytes nonzero(valid.begin(), valid.end());
    nonzero.back() = 0x01;
    rejects(nonzero, "non-zero padding");
    rejects(Bytes(512, 0), "more than one block"); // an empty message padded to two blocks
}

TEST(Session, OversizedMessageIsRefusedWithoutUsingACounter) {
    crypto::SessionKeys keys;
    keys.c2d.bytes.fill(1);
    keys.d2c.bytes.fill(2);
    crypto::SecureChannel tx(keys, crypto::Hash{}, false);
    crypto::SecureChannel rx(keys, crypto::Hash{}, true);
    const Bytes big(kMaxMessage, 'x');
    const auto r = tx.seal(big);
    ASSERT_FALSE(r.has_value());
    EXPECT_EQ(r.error().kind(), ErrorKind::Invalid);
    const auto j = nlohmann::json::parse(as_chars(tx.seal(as_bytes(R"({"t":"scan"})")).value()));
    EXPECT_EQ(j["n"].get<std::uint64_t>(), 1U) << "the refused message did not consume n";
    EXPECT_TRUE(rx.open(1, j["iv"].get<std::string>(), j["ct"].get<std::string>()).has_value());
}

TEST(Session, VersionMismatchAndSecondHelloAreRejected) {
    MemoryAttemptStore store;
    DeviceSession dev(genuine());
    const auto ev = dev.handle(as_bytes(R"({"t":"hello","v":2,"share":""})"), store, kNow);
    EXPECT_EQ(std::get<device::SendEvent>(ev.at(0)).bytes, to_bytes(R"({"t":"error","code":"version"})"));

    auto [cfg, m1] = ConfiguratorSession::start(anchor(), label(kCode), kNow);
    DeviceSession dev2(genuine());
    (void)dev2.handle(m1, store, kNow);
    EXPECT_TRUE(closed_with(dev2.handle(m1, store, kNow), "one hello"));
}

// ------------------------------------------------------------------ input validation

TEST(Session, ChunkFramingErrors) {
    chunk::Reassembler r;
    EXPECT_FALSE(r.push(Bytes{}).has_value()) << "empty";
    EXPECT_FALSE(r.push(Bytes{0x00, 1, 2}).has_value()) << "continuation without start";
    EXPECT_FALSE(r.push(Bytes{0x41, 1}).has_value()) << "reserved bit";
    chunk::Reassembler r2;
    ASSERT_TRUE(r2.push(Bytes{0x40}).has_value());
    Bytes big(8194, 0);
    big.at(0) = 0x00;
    EXPECT_FALSE(r2.push(big).has_value()) << "oversize";
    EXPECT_FALSE(chunk::split(as_bytes("x"), 22).has_value()) << "MTU below 23";
    EXPECT_FALSE(chunk::split(Bytes(8193, 0), 517).has_value()) << "message over 8192 bytes";
    EXPECT_EQ(chunk::split(Bytes{}, 23).value(), std::vector<Bytes>{Bytes{0xC0}});
    // PROTOCOL §2.4: never longer than the 512-byte ATT value limit, whatever the MTU.
    for (const std::size_t mtu : {std::size_t{515}, std::size_t{516}, std::size_t{517}}) {
        const auto pieces = chunk::split(Bytes(2000, 0x41), mtu).value();
        EXPECT_EQ(pieces.front().size(), std::min<std::size_t>(mtu - 3, 512)) << "MTU " << mtu;
        for (const Bytes& p : pieces) {
            EXPECT_LE(p.size(), chunk::kMaxChunk) << "MTU " << mtu;
        }
    }
}

TEST(Session, WifiCredentialsValidation) {
    auto c = creds("short");
    EXPECT_FALSE(c.validate().has_value()) << "WPA2 needs 8+ characters";
    c.psk = Secret(std::string(64, 'z'));
    EXPECT_FALSE(c.validate().has_value()) << "64 non-hex characters";
    c.psk = Secret(std::string(64, 'a'));
    EXPECT_TRUE(c.validate().has_value()) << "64 hex digits = raw PSK";
    c.security = Security::Wpa3;
    c.psk = Secret("x");
    EXPECT_TRUE(c.validate().has_value()) << "WPA3 allows short passwords";
    c.security = Security::Open;
    EXPECT_FALSE(c.validate().has_value()) << "open network with a password";
    c.psk = Secret("");
    EXPECT_TRUE(c.validate().has_value());
    c.country = "gb";
    EXPECT_FALSE(c.validate().has_value()) << "country must be uppercase";
    c.country.reset();
    c.ssid = std::string(33, 'x');
    EXPECT_FALSE(c.validate().has_value()) << "SSID over 32 bytes";

    // The configurator refuses enterprise networks locally (never sent).
    MemoryAttemptStore store;
    DeviceSession dev(genuine());
    auto cfg = authenticated(dev, store);
    auto e = creds(kPsk);
    e.security = Security::Enterprise;
    EXPECT_EQ(cfg.request_set_wifi(e).error().kind(), ErrorKind::Invalid);
}

TEST(Session, LabelsAndSetupCodes) {
    const auto l = Label::parse(" TETON:1;ID=3f9a2c;CODE=48213-90756; ").value();
    EXPECT_EQ(l.device_id, "3F9A2C");
    EXPECT_EQ(l.setup_code.digits(), "4821390756");
    EXPECT_EQ(l.setup_code.formatted(), "48213-90756");
    EXPECT_EQ(SetupCode::parse("48213 90756").value().digits(), "4821390756");
    EXPECT_FALSE(Label::parse("TETON:1;ID=3F9A2C;").has_value());
    EXPECT_FALSE(Label::parse("WIFI:S:x;;").has_value());
    EXPECT_FALSE(Label::make("3F9A2", kCode).has_value());
    EXPECT_FALSE(Label::make("3F9A2C", "48213907").has_value()) << "old 8-digit labels are refused";
    EXPECT_FALSE(Label::make("3F9A2C", "48213907561").has_value());
    EXPECT_FALSE(Label::make("3F9A2C", "48213-9075x").has_value());
}

TEST(Session, SiteProfileRoundtripAndWrongPassphrase) {
    profile::SiteProfile p;
    p.name = "Wing 4";
    p.ssid = std::string(kSsid);
    p.security = Security::Wpa2;
    p.psk = Secret(kPsk);
    p.country = "GB";
    const std::string env = profile::encrypt(p, "correct horse").value();
    EXPECT_TRUE(env.starts_with(profile::kPrefix));
    EXPECT_EQ(env.find(kPsk), std::string::npos);
    EXPECT_EQ(profile::decrypt(env, "correct horse").value(), p);
    EXPECT_EQ(profile::decrypt(env, "wrong horse").error().kind(), ErrorKind::ProfileDecrypt);
    auto bad = p;
    bad.psk = Secret("short");
    EXPECT_FALSE(profile::encrypt(bad, "correct horse").has_value()) << "unusable profiles are never written";
    const auto short_pass = profile::encrypt(p, "short pass");
    ASSERT_FALSE(short_pass.has_value()) << "passphrases under 12 characters are refused";
    EXPECT_EQ(short_pass.error().kind(), ErrorKind::Invalid);
    EXPECT_NE(profile::encrypt(p, "correct horse").value(), env) << "fresh salt and a fresh IV";
}

TEST(Session, ParseErrorsNeverEchoMessageContent) {
    // A string where a number is expected: nothing the device emits quotes it.
    MemoryAttemptStore store;
    DeviceSession dev(genuine());
    for (const auto& e : dev.handle(as_bytes(R"({"t":"hello","v":"SECRET-PASSWORD-123","share":""})"), store, kNow)) {
        std::string text;
        if (const auto* s = std::get_if<device::SendEvent>(&e)) {
            text = std::string(as_chars(s->bytes));
        } else if (const auto* c = std::get_if<device::CloseEvent>(&e)) {
            text = c->reason;
        }
        EXPECT_EQ(text.find("SECRET-PASSWORD-123"), std::string::npos) << "leaked: " << text;
    }
}

TEST(Session, JsonDuplicateKeysAndDeepNestingAreRejected) {
    MemoryAttemptStore store;
    // Duplicate "v": two implementations could disagree on which one counts.
    DeviceSession dev(genuine());
    EXPECT_TRUE(closed_with(dev.handle(as_bytes(R"({"t":"hello","v":1,"v":2,"share":""})"), store, kNow), "malformed"));
    // Nesting deeper than 8 levels.
    DeviceSession dev2(genuine());
    const std::string deep = R"({"t":"hello","x":[[[[[[[[[[1]]]]]]]]]]})";
    EXPECT_TRUE(closed_with(dev2.handle(as_bytes(deep), store, kNow), "malformed"));
}

TEST(Session, TheDeviceLabelAloneCannotProvision) {
    // PROTOCOL §10 (R16): the label on the compute carries only the ID.
    const auto r = Label::parse("TETON:1;ID=3F9A2C;");
    ASSERT_FALSE(r.has_value());
    EXPECT_NE(r.error().message().find("setup card"), std::string::npos);
}
