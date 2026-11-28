// The gateway agent core (docs/GATEWAY.md §3, §4.3, §6), driven by a real
// ConfiguratorSession through real chunking. BlueZ and NetworkManager are
// replaced by this file: it reads the agent's actions and answers them.

#include "helpers.hpp"
#include "keymaker/chunk.hpp"
#include "keymaker/configurator.hpp"
#include "keymaker/gateway/agent.hpp"
#include "keymaker/label.hpp"

#include <gtest/gtest.h>

using namespace keymaker;
using namespace keymaker::test;
using namespace keymaker::gateway;
using configurator::ConfigEvent;
using configurator::ConfiguratorSession;

namespace {

constexpr std::size_t kMtu = 23;
const ConnId kA = "/org/bluez/hci0/dev_AA_AA_AA_AA_AA_AA";
const ConnId kB = "/org/bluez/hci0/dev_BB_BB_BB_BB_BB_BB";

template <class T> std::vector<T> all_of(const Actions& actions) {
    std::vector<T> out;
    for (const Action& a : actions) {
        if (const auto* t = std::get_if<T>(&a)) {
            out.push_back(*t);
        }
    }
    return out;
}
template <class T> bool has(const Actions& actions) {
    return !all_of<T>(actions).empty();
}
bool disconnects(const Actions& actions, const ConnId& c) {
    for (const auto& d : all_of<Disconnect>(actions)) {
        if (d.conn == c) {
            return true;
        }
    }
    return false;
}
std::optional<bool> advertising(const Actions& actions) {
    const auto a = all_of<SetAdvertising>(actions);
    return a.empty() ? std::nullopt : std::optional<bool>(a.back().on);
}

WifiCredentials creds(std::string_view psk) {
    return WifiCredentials{std::string(kSsid), Secret(psk), Security::Wpa2, false, std::string("GB")};
}

/// The agent plus one configurator talking to it as central `conn`.
struct Bench {
    device::MemoryAttemptStore attempts;
    MemoryStateStore store;
    Agent agent;
    Clock now{.mono_ms = 1'000, .unix_s = kNow};
    std::optional<ConfiguratorSession> cfg;
    chunk::Reassembler rx;
    std::vector<WifiCredentials> applied; // what the agent asked NetworkManager to join
    int scans = 0;

    Bench() : agent(genuine(), attempts, store, "test-boot") {}

    Actions start() { return agent.start(now).value(); }

    /// Configurator -> gateway, as chunked writes from `conn`.
    Actions write(const ConnId& conn, ByteView msg) {
        Actions out;
        for (const Bytes& c : chunk::split(msg, kMtu).value()) {
            auto w = agent.on_write(conn, c, kMtu, now);
            EXPECT_TRUE(w.accepted);
            observe(w.actions);
            out.insert(out.end(), w.actions.begin(), w.actions.end());
        }
        return out;
    }

    /// Note the system requests in `actions` (the fake NetworkManager).
    void observe(const Actions& actions) {
        for (const Action& a : actions) {
            if (const auto* w = std::get_if<ApplyWifi>(&a)) {
                applied.push_back(WifiCredentials{w->creds.ssid, Secret(w->creds.psk.view()), w->creds.security,
                                                  w->creds.hidden, w->creds.country});
            } else if (std::holds_alternative<RequestScan>(a)) {
                ++scans;
            }
        }
    }

    /// Gateway -> configurator: feed the notifications for `conn` to the
    /// configurator; returns its events (or the first error).
    std::vector<Result<ConfigEvent>> deliver(const Actions& actions, const ConnId& conn = kA) {
        std::vector<Result<ConfigEvent>> out;
        for (const auto& n : all_of<Notify>(actions)) {
            EXPECT_EQ(n.conn, conn) << "a notification went to the wrong central";
            EXPECT_LE(n.chunk.size(), kMtu - 3) << "chunk does not fit one notification";
            if (auto m = rx.push(n.chunk).value()) {
                out.push_back(cfg->handle(*m));
            }
        }
        return out;
    }

    /// Connect `conn` and run the handshake with setup code `code`.
    Result<ConfigEvent> handshake(std::string_view code = kCode, const ConnId& conn = kA) {
        (void)agent.on_connected(conn, now);
        auto [c, m1] = ConfiguratorSession::start(anchor(), Label::make("3F9A2C", code).value(), kNow);
        cfg.emplace(std::move(c));
        auto evs = deliver(write(conn, m1), conn);
        Result<ConfigEvent> last = configurator::Pending{};
        for (auto& e : evs) {
            if (!e) {
                return e;
            }
            last = std::move(e);
        }
        const auto* m4 = std::get_if<configurator::SendBytes>(&*last);
        if (m4 == nullptr) {
            return last;
        }
        auto after = deliver(write(conn, m4->bytes), conn);
        return after.empty() ? Result<ConfigEvent>(configurator::Pending{}) : std::move(after.back());
    }

    /// set_wifi; returns the configurator's events up to "connecting".
    std::vector<Result<ConfigEvent>> set_wifi(std::string_view psk) {
        return deliver(write(kA, cfg->request_set_wifi(creds(psk)).value()));
    }

    /// The fake NetworkManager answers the pending ApplyWifi.
    std::vector<Result<ConfigEvent>> wifi_answer(bool ok, std::optional<FailureReason> reason = std::nullopt) {
        WifiOutcome o;
        o.ok = ok;
        if (ok) {
            o.ip = "192.168.50.23";
            o.gateway = "192.168.50.1";
            o.gateway_reachable = true;
            o.connection_uuid = "uuid-1";
        } else {
            o.reason = reason;
        }
        return deliver(agent.on_wifi_result(o, now));
    }

    void advance_ms(std::uint64_t ms) {
        now.mono_ms += ms;
        now.unix_s += ms / 1000;
    }
};

template <class T> const T& ev(const Result<ConfigEvent>& r) {
    return std::get<T>(r.value());
}

} // namespace

// ------------------------------------------------------------------ lifecycle

TEST(Gateway, UnprovisionedGatewayPowersBluetoothAndAdvertises) {
    Bench b;
    const Actions a = b.start();
    EXPECT_TRUE(all_of<SetBluetooth>(a).at(0).on);
    EXPECT_EQ(advertising(a), std::optional<bool>(true));
    EXPECT_EQ(all_of<Publish>(a).back().status.state, LifecycleState::Unprovisioned);
    EXPECT_EQ(as_chars(b.agent.info(kA)), R"({"device_id":"3F9A2C","state":"unprovisioned","v":1})");
}

TEST(Gateway, FullProvisioningEndsProvisionedWithBluetoothOff) {
    Bench b;
    (void)b.start();
    ASSERT_TRUE(std::holds_alternative<configurator::Authenticated>(b.handshake().value()));

    // Scan: hidden networks and other Teton gateways are left out, strongest first.
    Actions a = b.write(kA, b.cfg->request_scan().value());
    EXPECT_EQ(b.scans, 1);
    auto evs = b.deliver(b.agent.on_scan_result(std::vector<Network>{{"Guest", 40, Security::Open},
                                                                     {"", 90, Security::Wpa2},
                                                                     {"Teton-0A0B0C", 95, Security::Wpa2},
                                                                     {std::string(kSsid), 84, Security::Wpa2}},
                                                b.now));
    const auto& nets = ev<configurator::NetworksEvent>(evs.at(0)).networks;
    ASSERT_EQ(nets.size(), 2U);
    EXPECT_EQ(nets.at(0).ssid, kSsid);
    EXPECT_EQ(nets.at(1).ssid, "Guest");

    // Wrong password: signed failure, session stays open.
    evs = b.set_wifi("not-the-password");
    EXPECT_EQ(ev<configurator::StatusEvent>(evs.at(0)).state, "connecting");
    ASSERT_EQ(b.applied.size(), 1U);
    EXPECT_EQ(b.applied.at(0).psk.view(), "not-the-password");
    EXPECT_EQ(b.applied.at(0).country, std::optional<std::string>("GB"));
    evs = b.wifi_answer(false, FailureReason::WrongPassword);
    EXPECT_EQ(ev<configurator::ResultEvent>(evs.at(0)).result.body.reason, FailureReason::WrongPassword);

    // Right password: signed success with the agent's boot facts.
    (void)b.set_wifi(kPsk);
    evs = b.wifi_answer(true);
    const auto& good = ev<configurator::ResultEvent>(evs.at(0)).result;
    EXPECT_TRUE(good.body.ok);
    EXPECT_EQ(good.body.ssid, kSsid);
    EXPECT_EQ(good.body.boot_id, "test-boot");
    EXPECT_EQ(good.body.uptime_s, b.now.mono_ms / 1000);
    EXPECT_TRUE(configurator::verify_receipt(anchor(), good.cert_der, good.transcript_hash, good.body_bytes,
                                             good.sig_der, "3F9A2C", kNow)
                    .has_value());

    // finish -> bye, then provisioned: Bluetooth off, state persisted.
    a = b.write(kA, b.cfg->request_finish().value());
    evs = b.deliver(a);
    EXPECT_TRUE(std::holds_alternative<configurator::ByeEvent>(evs.at(0).value()));
    EXPECT_TRUE(disconnects(a, kA));
    EXPECT_FALSE(all_of<SetBluetooth>(a).back().on);
    EXPECT_EQ(b.store.state.state, LifecycleState::Provisioned);
    EXPECT_EQ(b.store.state.connection_uuid, std::optional<std::string>("uuid-1"));
    EXPECT_EQ(b.store.state.country, std::optional<std::string>("GB"));
    EXPECT_TRUE(b.store.state.last_result->ok);
    EXPECT_EQ(b.agent.status().state, LifecycleState::Provisioned);
    EXPECT_FALSE(b.agent.allow_pairing(kB)) << "no more pairing once provisioned";
}

TEST(Gateway, DisconnectAfterASuccessfulResultStillProvisions) {
    Bench b;
    (void)b.start();
    ASSERT_TRUE(std::holds_alternative<configurator::Authenticated>(b.handshake().value()));
    (void)b.set_wifi(kPsk);
    (void)b.wifi_answer(true);
    const Actions a = b.agent.on_disconnected(kA, b.now); // walked away before finish
    EXPECT_EQ(b.store.state.state, LifecycleState::Provisioned);
    EXPECT_FALSE(all_of<SetBluetooth>(a).back().on);
}

TEST(Gateway, AFailedRetryAfterASuccessDoesNotProvision) {
    Bench b;
    (void)b.start();
    ASSERT_TRUE(std::holds_alternative<configurator::Authenticated>(b.handshake().value()));
    (void)b.set_wifi(kPsk);
    (void)b.wifi_answer(true);
    (void)b.set_wifi("another-network-pw");
    (void)b.wifi_answer(false, FailureReason::NetworkNotFound);
    const Actions a = b.write(kA, b.cfg->request_finish().value());
    EXPECT_EQ(b.store.state.state, LifecycleState::Unprovisioned) << "only the last result counts";
    EXPECT_EQ(advertising(a), std::optional<bool>(true));
}

TEST(Gateway, StartWhenProvisionedKeepsBluetoothOffAndReappliesTheCountry) {
    Bench b;
    b.store.state = PersistentState{.state = LifecycleState::Provisioned,
                                    .connection_uuid = "uuid-1",
                                    .country = "GB",
                                    .last_result = std::nullopt};
    const Actions a = b.start();
    EXPECT_EQ(all_of<SetCountry>(a).at(0).country, "GB");
    EXPECT_FALSE(all_of<SetBluetooth>(a).at(0).on);
    EXPECT_FALSE(advertising(a).value_or(false));
    EXPECT_TRUE(disconnects(b.agent.on_connected(kA, b.now), kA));
    EXPECT_FALSE(b.agent.allow_pairing(kA));
}

TEST(Gateway, DamagedStateFileStopsTheStart) {
    struct Damaged final : StateStore {
        Result<PersistentState> load() override { return keymaker::fail(ErrorKind::Io, "state.json: invalid"); }
        keymaker::Status save(const PersistentState& /*s*/) override { return {}; }
    };
    device::MemoryAttemptStore attempts;
    Damaged store;
    Agent agent(genuine(), attempts, store, "boot");
    EXPECT_FALSE(agent.start(Clock{}).has_value()) << "fail closed: never advertise on a guess";
    EXPECT_FALSE(agent.allow_pairing(kA));
}

TEST(Gateway, ResetReturnsToUnprovisionedAndKeepsTheAttemptCounter) {
    Bench b;
    b.store.state.state = LifecycleState::Provisioned;
    b.store.state.connection_uuid = "uuid-1";
    b.store.state.country = "GB";
    (void)b.start();
    b.attempts.state.failures = 3;
    const Actions a = b.agent.reset(b.now);
    EXPECT_EQ(all_of<DeleteWifi>(a).at(0).connection_uuid, "uuid-1");
    EXPECT_TRUE(all_of<SetBluetooth>(a).back().on);
    EXPECT_EQ(advertising(a), std::optional<bool>(true));
    EXPECT_EQ(b.store.state, PersistentState{});
    EXPECT_EQ(b.attempts.state.failures, 3U) << "a reset must not hand out new guesses";
}

TEST(Gateway, GoesOfflineAfterTheRetryWindowAndBack) {
    Bench b;
    b.store.state.state = LifecycleState::Provisioned;
    (void)b.start();
    (void)b.agent.on_connectivity(true, b.now);
    EXPECT_FALSE(b.agent.next_deadline_ms().has_value());
    (void)b.agent.on_connectivity(false, b.now);
    EXPECT_EQ(b.agent.next_deadline_ms(), std::optional<std::uint64_t>(b.now.mono_ms + Config{}.retry_window_ms));
    b.advance_ms(Config{}.retry_window_ms - 1);
    EXPECT_FALSE(has<Publish>(b.agent.on_timer(b.now)));
    b.advance_ms(1);
    (void)b.agent.on_timer(b.now);
    EXPECT_EQ(b.store.state.state, LifecycleState::Offline);
    (void)b.agent.on_connectivity(true, b.now);
    EXPECT_EQ(b.store.state.state, LifecycleState::Provisioned);
}

// ------------------------------------------------------------------ one configurator at a time

TEST(Gateway, ASecondCentralIsRefusedWithoutDisturbingTheSession) {
    Bench b;
    (void)b.start();
    Actions a = b.agent.on_connected(kA, b.now);
    EXPECT_EQ(advertising(a), std::optional<bool>(false)) << "no advertising during a session";

    // PROTOCOL §2.3: refused at connection and pairing, never notified.
    a = b.agent.on_connected(kB, b.now);
    EXPECT_TRUE(disconnects(a, kB));
    EXPECT_FALSE(has<Notify>(a));
    EXPECT_FALSE(b.agent.allow_pairing(kB));
    EXPECT_TRUE(b.agent.allow_pairing(kA));
    // Already paired? Its writes get an ATT error and INFO says busy.
    const auto w = b.agent.on_write(kB, Bytes{0xC0, '{', '}'}, kMtu, b.now);
    EXPECT_FALSE(w.accepted);
    EXPECT_TRUE(disconnects(w.actions, kB));
    EXPECT_FALSE(has<Notify>(w.actions));
    EXPECT_EQ(as_chars(b.agent.info(kB)), R"({"device_id":"3F9A2C","state":"busy","v":1})");
    EXPECT_EQ(as_chars(b.agent.info(kA)), R"({"device_id":"3F9A2C","state":"unprovisioned","v":1})");

    // The session in progress is unaffected.
    EXPECT_TRUE(std::holds_alternative<configurator::Authenticated>(b.handshake().value()));
}

TEST(Gateway, AdvertisingResumesWhenASessionEndsUnprovisioned) {
    Bench b;
    (void)b.start();
    (void)b.agent.on_connected(kA, b.now);
    const Actions a = b.agent.on_disconnected(kA, b.now);
    EXPECT_EQ(advertising(a), std::optional<bool>(true));
    EXPECT_TRUE(b.agent.allow_pairing(kB)) << "the next configurator may connect";
}

TEST(Gateway, LockedOutGatewayAnswersAndDisconnects) {
    Bench b;
    (void)b.start();
    b.attempts.state.locked_until = kNow + 100;
    const auto r = b.handshake();
    EXPECT_EQ(ev<configurator::DeviceErrorEvent>(r).code, "locked_out");
    EXPECT_FALSE(b.agent.status().session_active);
}

TEST(Gateway, OverlappingRequestGetsBadRequestAndTheSessionContinues) {
    Bench b;
    (void)b.start();
    ASSERT_TRUE(std::holds_alternative<configurator::Authenticated>(b.handshake().value()));
    (void)b.set_wifi(kPsk); // NetworkManager still connecting
    auto evs = b.deliver(b.write(kA, b.cfg->request_scan().value()));
    EXPECT_EQ(ev<configurator::DeviceErrorEvent>(evs.at(0)).code, "bad_request");
    EXPECT_EQ(b.scans, 0);
    EXPECT_TRUE(b.cfg->is_authenticated());
    evs = b.wifi_answer(true);
    EXPECT_TRUE(ev<configurator::ResultEvent>(evs.at(0)).result.body.ok);
}

// ------------------------------------------------------------------ timers

TEST(Gateway, HandshakeMustFinishWithin30Seconds) {
    Bench b;
    (void)b.start();
    (void)b.agent.on_connected(kA, b.now);
    EXPECT_EQ(b.agent.next_deadline_ms(), std::optional<std::uint64_t>(b.now.mono_ms + 30'000));
    b.advance_ms(29'999);
    EXPECT_FALSE(disconnects(b.agent.on_timer(b.now), kA));
    b.advance_ms(1);
    const Actions a = b.agent.on_timer(b.now);
    EXPECT_TRUE(disconnects(a, kA));
    EXPECT_EQ(advertising(a), std::optional<bool>(true));
}

TEST(Gateway, IdleSessionIsClosedAfter120Seconds) {
    Bench b;
    (void)b.start();
    ASSERT_TRUE(std::holds_alternative<configurator::Authenticated>(b.handshake().value()));
    b.advance_ms(120'000);
    EXPECT_TRUE(disconnects(b.agent.on_timer(b.now), kA));
}

TEST(Gateway, NetworkManagerTimeoutBecomesASignedTimeoutResult) {
    Bench b;
    (void)b.start();
    ASSERT_TRUE(std::holds_alternative<configurator::Authenticated>(b.handshake().value()));
    (void)b.set_wifi(kPsk);
    b.advance_ms(45'000);
    const Actions a = b.agent.on_timer(b.now);
    EXPECT_TRUE(has<CancelWifi>(a));
    auto evs = b.deliver(a);
    EXPECT_EQ(ev<configurator::ResultEvent>(evs.at(0)).result.body.reason, FailureReason::Timeout);
    // A late answer from NetworkManager is ignored.
    WifiOutcome late;
    late.ok = true;
    EXPECT_FALSE(has<Notify>(b.agent.on_wifi_result(late, b.now)));
}

TEST(Gateway, DisconnectWhileConnectingCancelsTheWifiAttempt) {
    Bench b;
    (void)b.start();
    ASSERT_TRUE(std::holds_alternative<configurator::Authenticated>(b.handshake().value()));
    (void)b.set_wifi(kPsk);
    const Actions a = b.agent.on_disconnected(kA, b.now);
    EXPECT_TRUE(has<CancelWifi>(a));
    EXPECT_EQ(b.store.state.state, LifecycleState::Unprovisioned);
}
