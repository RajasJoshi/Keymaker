// The compute agent core (docs/COMPUTE.md §3, §4.3, §6), driven by a real
// ConfiguratorSession through real chunking. BlueZ and NetworkManager are
// replaced by this file: it reads the agent's actions and answers them.

#include "helpers.hpp"
#include "keymaker/chunk.hpp"
#include "keymaker/compute/agent.hpp"
#include "keymaker/compute/files.hpp"
#include "keymaker/configurator.hpp"
#include "keymaker/label.hpp"

#include <fstream>
#include <gtest/gtest.h>
#include <iterator>

using namespace keymaker;
using namespace keymaker::test;
using namespace keymaker::compute;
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
    std::vector<std::string> journal;      // every Log action: what reaches the journal
    std::vector<StatusSnapshot> published; // every Publish action: the D-Bus status and state file

    Bench() : agent(genuine(), attempts, store, "test-boot") {}

    Actions start() { return agent.start(now).value(); }

    /// Configurator -> compute, as chunked writes from `conn`.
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
            } else if (const auto* l = std::get_if<Log>(&a)) {
                journal.push_back(l->event + " " + l->detail);
            } else if (const auto* p = std::get_if<Publish>(&a)) {
                published.push_back(p->status);
            }
        }
    }

    /// Compute -> configurator: feed the notifications for `conn` to the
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
        const Actions a = agent.on_wifi_result(o, now);
        observe(a);
        return deliver(a);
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

TEST(Compute, UnprovisionedComputePowersBluetoothAndAdvertises) {
    Bench b;
    const Actions a = b.start();
    EXPECT_TRUE(all_of<SetBluetooth>(a).at(0).on);
    EXPECT_EQ(advertising(a), std::optional<bool>(true));
    EXPECT_EQ(all_of<Publish>(a).back().status.state, LifecycleState::Unprovisioned);
    EXPECT_EQ(as_chars(b.agent.info(kA)), R"({"device_id":"3F9A2C","state":"unprovisioned","v":1})");
}

TEST(Compute, FullProvisioningEndsProvisionedWithBluetoothOff) {
    Bench b;
    (void)b.start();
    ASSERT_TRUE(std::holds_alternative<configurator::Authenticated>(b.handshake().value()));

    // Scan: hidden networks and other Teton computes are left out, strongest first.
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

// ------------------------------------------------------------------ commit on finish (PROTOCOL §7.4, §7.6)

TEST(Compute, LinkLostBeforeFinishKeepsTheConnectionThenRollsBack) {
    Bench b;
    (void)b.start();
    ASSERT_TRUE(std::holds_alternative<configurator::Authenticated>(b.handshake().value()));
    (void)b.set_wifi(kPsk);
    (void)b.wifi_answer(true);
    Actions a = b.agent.on_disconnected(kA, b.now); // link lost before finish
    EXPECT_EQ(b.store.state.state, LifecycleState::Unprovisioned) << "not committed without finish";
    EXPECT_EQ(b.store.state.pending_uuid, std::optional<std::string>("uuid-1"));
    EXPECT_FALSE(has<DeleteWifi>(a)) << "the joined connection stays up during the fail-safe";
    EXPECT_EQ(advertising(a), std::optional<bool>(true)) << "the configurator must be able to come back";
    EXPECT_EQ(b.agent.next_deadline_ms(), std::optional<std::uint64_t>(b.now.mono_ms + Config{}.failsafe_ms));

    b.advance_ms(Config{}.failsafe_ms);
    a = b.agent.on_timer(b.now);
    ASSERT_EQ(all_of<DeleteWifi>(a).size(), 1U);
    EXPECT_EQ(all_of<DeleteWifi>(a).at(0).connection_uuid, "uuid-1");
    EXPECT_EQ(b.store.state.pending_uuid, std::nullopt);
    EXPECT_EQ(b.store.state.state, LifecycleState::Unprovisioned);
    EXPECT_EQ(b.agent.status().last_result, std::nullopt) << "no success shown for a rolled-back network";
    EXPECT_EQ(all_of<Publish>(a).back().status.last_result, std::nullopt);
}

TEST(Compute, ReconnectGetResultAndFinishCommitsThePendingConnection) {
    Bench b;
    (void)b.start();
    ASSERT_TRUE(std::holds_alternative<configurator::Authenticated>(b.handshake().value()));
    (void)b.set_wifi(kPsk);
    (void)b.wifi_answer(true);
    (void)b.agent.on_disconnected(kA, b.now);
    b.advance_ms(60'000);

    // A new session, authenticated again: get_result returns the same body,
    // signed under the new transcript hash.
    b.rx.reset();
    ASSERT_TRUE(std::holds_alternative<configurator::Authenticated>(b.handshake().value()));
    auto evs = b.deliver(b.write(kA, b.cfg->request_get_result().value()));
    const auto& again = ev<configurator::ResultEvent>(evs.at(0)).result;
    EXPECT_TRUE(again.body.ok);
    EXPECT_EQ(again.body.uptime_s, 1U) << "the original body, not a new one";
    EXPECT_TRUE(configurator::verify_receipt(anchor(), again.cert_der, again.transcript_hash, again.body_bytes,
                                             again.sig_der, "3F9A2C", kNow)
                    .has_value());

    const Actions a = b.write(kA, b.cfg->request_finish().value());
    EXPECT_TRUE(std::holds_alternative<configurator::ByeEvent>(b.deliver(a).at(0).value()));
    EXPECT_EQ(b.store.state.state, LifecycleState::Provisioned);
    EXPECT_EQ(b.store.state.connection_uuid, std::optional<std::string>("uuid-1"));
    EXPECT_EQ(b.store.state.country, std::optional<std::string>("GB"));
    EXPECT_EQ(b.store.state.pending_uuid, std::nullopt);
    EXPECT_FALSE(has<DeleteWifi>(a));
    EXPECT_FALSE(all_of<SetBluetooth>(a).back().on);
}

TEST(Compute, FinishWithoutFetchingTheResultDoesNotCommit) {
    Bench b;
    (void)b.start();
    ASSERT_TRUE(std::holds_alternative<configurator::Authenticated>(b.handshake().value()));
    (void)b.set_wifi(kPsk);
    (void)b.wifi_answer(true);
    (void)b.agent.on_disconnected(kA, b.now);
    b.rx.reset();
    ASSERT_TRUE(std::holds_alternative<configurator::Authenticated>(b.handshake().value()));
    (void)b.write(kA, b.cfg->request_finish().value()); // acknowledges nothing it verified
    EXPECT_EQ(b.store.state.state, LifecycleState::Unprovisioned);
    EXPECT_EQ(b.store.state.pending_uuid, std::optional<std::string>("uuid-1")) << "still pending";
}

TEST(Compute, GetResultWithoutAResultAnswersNoResultAndKeepsTheSession) {
    Bench b;
    (void)b.start();
    ASSERT_TRUE(std::holds_alternative<configurator::Authenticated>(b.handshake().value()));
    auto evs = b.deliver(b.write(kA, b.cfg->request_get_result().value()));
    EXPECT_EQ(ev<configurator::DeviceErrorEvent>(evs.at(0)).code, "no_result");
    EXPECT_TRUE(b.cfg->is_authenticated()) << "no_result leaves the session open";
    EXPECT_TRUE(b.agent.status().session_active);
}

TEST(Compute, RebootDuringTheFailSafeRollsBack) {
    Bench b;
    b.store.state.pending_uuid = "uuid-9";
    b.store.state.last_result = ResultBody{};
    const Actions a = b.start();
    ASSERT_EQ(all_of<DeleteWifi>(a).size(), 1U);
    EXPECT_EQ(all_of<DeleteWifi>(a).at(0).connection_uuid, "uuid-9");
    EXPECT_EQ(b.store.state.pending_uuid, std::nullopt);
    EXPECT_EQ(b.store.state.last_result, std::nullopt);
}

TEST(Compute, ANewSetWifiReplacesThePendingConnection) {
    Bench b;
    (void)b.start();
    ASSERT_TRUE(std::holds_alternative<configurator::Authenticated>(b.handshake().value()));
    (void)b.set_wifi(kPsk);
    (void)b.wifi_answer(true);
    (void)b.agent.on_disconnected(kA, b.now);
    b.rx.reset();
    ASSERT_TRUE(std::holds_alternative<configurator::Authenticated>(b.handshake().value()));
    (void)b.set_wifi(kPsk);
    EXPECT_EQ(b.store.state.pending_uuid, std::nullopt) << "the adapter replaces the old attempt";
    (void)b.wifi_answer(true);
    const Actions a = b.write(kA, b.cfg->request_finish().value());
    EXPECT_EQ(b.store.state.state, LifecycleState::Provisioned);
    EXPECT_FALSE(has<DeleteWifi>(a));
}

// ------------------------------------------------------------------ setup window (PROTOCOL §2.1)

TEST(Compute, SetupWindowClosesAfter15MinutesAndBluetoothGoesOff) {
    Bench b;
    (void)b.start();
    EXPECT_TRUE(b.agent.status().setup_window_open);
    EXPECT_EQ(b.agent.next_deadline_ms(), std::optional<std::uint64_t>(b.now.mono_ms + Config{}.setup_window_ms));
    b.advance_ms(Config{}.setup_window_ms);
    const Actions a = b.agent.on_timer(b.now);
    EXPECT_EQ(advertising(a), std::optional<bool>(false));
    EXPECT_FALSE(all_of<SetBluetooth>(a).back().on);
    EXPECT_FALSE(b.agent.status().setup_window_open);
    EXPECT_FALSE(b.agent.allow_pairing(kA));
    EXPECT_TRUE(disconnects(b.agent.on_connected(kA, b.now), kA)) << "no sessions while the window is closed";
}

TEST(Compute, ASessionIsNotCutShortWhenTheWindowExpires) {
    Bench b;
    (void)b.start();
    b.advance_ms(Config{}.setup_window_ms - 10'000);
    ASSERT_TRUE(std::holds_alternative<configurator::Authenticated>(b.handshake().value()));
    b.advance_ms(20'000);
    EXPECT_FALSE(disconnects(b.agent.on_timer(b.now), kA));
    EXPECT_TRUE(b.agent.status().setup_window_open);
    const Actions a = b.agent.on_disconnected(kA, b.now);
    EXPECT_FALSE(b.agent.status().setup_window_open) << "the window closes when the session ends";
    EXPECT_FALSE(all_of<SetBluetooth>(a).back().on);
}

TEST(Compute, OpenSetupWindowReopensAnUnprovisionedComputeOnly) {
    Bench b;
    (void)b.start();
    b.advance_ms(Config{}.setup_window_ms);
    (void)b.agent.on_timer(b.now);
    ASSERT_FALSE(b.agent.status().setup_window_open);
    Actions a = b.agent.open_setup_window(b.now);
    EXPECT_TRUE(all_of<SetBluetooth>(a).back().on);
    EXPECT_EQ(advertising(a), std::optional<bool>(true));
    EXPECT_TRUE(b.agent.status().setup_window_open);

    Bench p;
    p.store.state.state = LifecycleState::Provisioned;
    (void)p.start();
    a = p.agent.open_setup_window(p.now);
    EXPECT_FALSE(has<SetBluetooth>(a)) << "a provisioned compute returns to setup only through reset";
    EXPECT_FALSE(p.agent.status().setup_window_open);
}

TEST(Compute, APendingResultKeepsTheWindowOpenUntilItsFailSafeEnds) {
    Bench b;
    (void)b.start();
    b.advance_ms(Config{}.setup_window_ms - 60'000); // one minute of window left
    ASSERT_TRUE(std::holds_alternative<configurator::Authenticated>(b.handshake().value()));
    (void)b.set_wifi(kPsk);
    (void)b.wifi_answer(true);
    (void)b.agent.on_disconnected(kA, b.now);
    b.advance_ms(120'000); // past the window, inside the fail-safe
    EXPECT_FALSE(has<SetBluetooth>(b.agent.on_timer(b.now)));
    EXPECT_TRUE(b.agent.status().setup_window_open);
}

TEST(Compute, AFailedRetryAfterASuccessDoesNotProvision) {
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

TEST(Compute, StartWhenProvisionedKeepsBluetoothOffAndReappliesTheCountry) {
    Bench b;
    b.store.state = PersistentState{.state = LifecycleState::Provisioned,
                                    .connection_uuid = "uuid-1",
                                    .country = "GB",
                                    .last_result = std::nullopt,
                                    .pending_uuid = std::nullopt};
    const Actions a = b.start();
    EXPECT_EQ(all_of<SetCountry>(a).at(0).country, "GB");
    EXPECT_FALSE(all_of<SetBluetooth>(a).at(0).on);
    EXPECT_FALSE(advertising(a).value_or(false));
    EXPECT_TRUE(disconnects(b.agent.on_connected(kA, b.now), kA));
    EXPECT_FALSE(b.agent.allow_pairing(kA));
}

TEST(Compute, DamagedStateFileStopsTheStart) {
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

TEST(Compute, ResetReturnsToUnprovisionedAndKeepsTheAttemptCounter) {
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

TEST(Compute, GoesOfflineAfterTheRetryWindowAndBack) {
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

TEST(Compute, ASecondCentralIsRefusedWithoutDisturbingTheSession) {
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

TEST(Compute, AdvertisingResumesWhenASessionEndsUnprovisioned) {
    Bench b;
    (void)b.start();
    (void)b.agent.on_connected(kA, b.now);
    const Actions a = b.agent.on_disconnected(kA, b.now);
    EXPECT_EQ(advertising(a), std::optional<bool>(true));
    EXPECT_TRUE(b.agent.allow_pairing(kB)) << "the next configurator may connect";
}

TEST(Compute, LockedOutComputeAnswersAndDisconnects) {
    Bench b;
    (void)b.start();
    b.attempts.state.locked_until = kNow + 100;
    const auto r = b.handshake();
    EXPECT_EQ(ev<configurator::DeviceErrorEvent>(r).code, "locked_out");
    EXPECT_FALSE(b.agent.status().session_active);
}

TEST(Compute, OverlappingRequestGetsBadRequestAndTheSessionContinues) {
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

TEST(Compute, HandshakeMustFinishWithin30Seconds) {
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

TEST(Compute, IdleSessionIsClosedAfter120Seconds) {
    Bench b;
    (void)b.start();
    ASSERT_TRUE(std::holds_alternative<configurator::Authenticated>(b.handshake().value()));
    b.advance_ms(120'000);
    EXPECT_TRUE(disconnects(b.agent.on_timer(b.now), kA));
}

TEST(Compute, NetworkManagerTimeoutBecomesASignedTimeoutResult) {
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

TEST(Compute, DisconnectWhileConnectingCancelsTheWifiAttempt) {
    Bench b;
    (void)b.start();
    ASSERT_TRUE(std::holds_alternative<configurator::Authenticated>(b.handshake().value()));
    (void)b.set_wifi(kPsk);
    const Actions a = b.agent.on_disconnected(kA, b.now);
    EXPECT_TRUE(has<CancelWifi>(a));
    EXPECT_EQ(b.store.state.state, LifecycleState::Unprovisioned);
}

TEST(Compute, NoSecretReachesTheJournalTheStatusServiceOrTheStateFile) {
    // SECURITY_MODEL invariant 6: a whole session, with a wrong
    // password and a retry, then finish. Every journal line, every status the
    // D-Bus service and /run/keymaker/state.json publish, and the persisted
    // state file are searched for the passwords and the setup code.
    Bench b;
    b.observe(b.start());
    ASSERT_TRUE(std::holds_alternative<configurator::Authenticated>(b.handshake().value()));
    (void)b.set_wifi("not-the-password");
    (void)b.wifi_answer(false, FailureReason::WrongPassword);
    (void)b.set_wifi(kPsk);
    (void)b.wifi_answer(true);
    b.observe(b.write(kA, b.cfg->request_finish().value()));
    ASSERT_EQ(b.agent.status().state, LifecycleState::Provisioned);
    ASSERT_FALSE(b.journal.empty());
    ASSERT_FALSE(b.published.empty());

    std::string everything;
    for (const std::string& line : b.journal) {
        everything += line + "\n";
    }
    for (const StatusSnapshot& s : b.published) {
        everything += as_chars(status_json(s.state, s.device_id, s.session_active, s.setup_window_open, s.last_result));
    }
    TempDir d;
    ASSERT_TRUE(FileStateStore(d.path / "state.json").save(b.store.state).has_value());
    std::ifstream state_file(d.path / "state.json");
    everything += std::string(std::istreambuf_iterator<char>(state_file), {});

    for (const std::string_view secret :
         {kPsk, std::string_view("not-the-password"), kCode, std::string_view("48213-90756")}) {
        EXPECT_EQ(everything.find(secret), std::string::npos) << "a secret reached the journal, status or state";
        EXPECT_EQ(everything.find(to_hex(as_bytes(secret))), std::string::npos) << "a secret, hex-encoded";
    }
}
