// The provisioning engine (ARCHITECTURE §2.1) against the real compute agent
// over the simulated link: the agent runs on its own thread behind a
// SimPeripheral, the engine drives it through SimRadio, the way the keymaker
// CLI does on a real radio. Covers the happy path, wrong code, lockout, a
// wrong password with retry, choosing a network, and both lost-link cases of
// PROTOCOL §7.4 (link lost before finish; bye lost after commit).

#include "helpers.hpp"
#include "keymaker/cli/catalogue.hpp"
#include "keymaker/cli/engine.hpp"
#include "keymaker/cli/receipts.hpp"
#include "keymaker/compute/agent.hpp"
#include "keymaker/link/sim.hpp"

#include <atomic>
#include <deque>
#include <gtest/gtest.h>
#include <mutex>
#include <thread>

using namespace keymaker;
using namespace keymaker::test;
using namespace keymaker::compute;

namespace {

/// The compute agent behind a simulated radio, on its own thread.
class SimCompute {
  public:
    enum class Mode : std::uint8_t {
        Normal,
        DropAfterResult, // the first successful result: close the link before finish arrives
        SwallowBye,      // commit on finish, but the bye never reaches the configurator
    };

    explicit SimCompute(Mode mode = Mode::Normal, std::uint64_t locked_until = 0) : mode_(mode) {
        attempts_.state.locked_until = locked_until;
        auto p = link::sim::SimPeripheral::bind(0, "Teton-3F9A2C", 185, nullptr);
        port_ = p->port();
        peripheral_ = std::make_unique<link::sim::SimPeripheral>(std::move(*p));
        (void)agent_.start(now());
        thread_ = std::thread([this] { loop(); });
    }
    SimCompute(const SimCompute&) = delete;
    SimCompute& operator=(const SimCompute&) = delete;
    SimCompute(SimCompute&&) = delete;
    SimCompute& operator=(SimCompute&&) = delete;
    ~SimCompute() {
        stop_ = true;
        (void)link::sim::scan({port_}, std::chrono::milliseconds(200)); // unblock accept()
        thread_.join();
    }

    [[nodiscard]] std::uint16_t port() const { return port_; }
    [[nodiscard]] LifecycleState state() const { return state_.load(); }
    [[nodiscard]] std::uint32_t failures() const { return failures_.load(); }

  private:
    Clock now() {
        mono_ += 10;
        return Clock{.mono_ms = mono_, .unix_s = kNow};
    }

    void loop() {
        while (!stop_) {
            auto conn = peripheral_->accept();
            if (stop_) {
                break;
            }
            if (conn) {
                serve(**conn);
            }
            state_ = agent_.status().state;
            failures_ = attempts_.state.failures;
            if (state_ == LifecycleState::Provisioned) {
                peripheral_.reset(); // Bluetooth off: no longer advertising
                return;
            }
        }
    }

    void serve(link::sim::SimPeripheralConn& conn) {
        const ConnId cid = "sim-" + std::to_string(++connections_);
        std::deque<Action> todo;
        const auto take = [&todo](Actions a) {
            for (Action& x : a) {
                todo.push_back(std::move(x));
            }
        };
        take(agent_.on_connected(cid, now()));
        bool drop_after_flush = false;
        for (;;) {
            while (!todo.empty()) {
                Action a = std::move(todo.front());
                todo.pop_front();
                if (auto* n = std::get_if<Notify>(&a)) {
                    (void)conn.notify(n->chunk);
                } else if (std::holds_alternative<Disconnect>(a)) {
                    take(agent_.on_disconnected(cid, now()));
                    todo.clear();
                    return;
                } else if (std::holds_alternative<RequestScan>(a)) {
                    take(agent_.on_scan_result(std::vector<Network>{{std::string(kSsid), 84, Security::Wpa2},
                                                                    {"StMarys-Guest", 40, Security::Open}},
                                               now()));
                } else if (auto* w = std::get_if<ApplyWifi>(&a)) {
                    WifiOutcome o;
                    o.ok = w->creds.psk.view() == kPsk;
                    if (o.ok) {
                        o.ip = "192.168.50.23";
                        o.gateway = "192.168.50.1";
                        o.gateway_reachable = true;
                        o.connection_uuid = "sim-uuid";
                        drop_after_flush = mode_ == Mode::DropAfterResult && !dropped_;
                    } else {
                        o.reason = FailureReason::WrongPassword;
                    }
                    take(agent_.on_wifi_result(o, now()));
                }
            }
            if (drop_after_flush) {
                dropped_ = true;
                (void)agent_.on_disconnected(cid, now()); // the link is gone before finish
                return;
            }
            auto chunk = conn.next_write();
            if (!chunk || !chunk->has_value()) {
                (void)agent_.on_disconnected(cid, now());
                return;
            }
            auto w = agent_.on_write(cid, **chunk, conn.mtu(), now());
            if (mode_ == Mode::SwallowBye && agent_.status().state == LifecycleState::Provisioned) {
                return; // committed; the bye in w.actions is lost with the link
            }
            take(std::move(w.actions));
        }
    }

    Mode mode_;
    device::MemoryAttemptStore attempts_;
    MemoryStateStore store_;
    Agent agent_{genuine(), attempts_, store_, "sim-boot"};
    std::uint64_t mono_ = 1'000;
    std::uint16_t port_ = 0;
    std::unique_ptr<link::sim::SimPeripheral> peripheral_;
    std::atomic<bool> stop_{false};
    std::atomic<LifecycleState> state_{LifecycleState::Unprovisioned};
    std::atomic<std::uint32_t> failures_{0};
    int connections_ = 0;
    bool dropped_ = false;
    std::thread thread_;
};

/// A scripted front end that records what it was shown.
struct ScriptUi final : cli::Ui {
    std::vector<std::string> events;
    std::deque<std::string> passwords;
    std::deque<bool> retries;
    std::optional<std::string> network_choice;
    std::vector<Network> offered;

    void on_event(const cli::Event& e) override {
        std::visit(
            [this](const auto& ev) {
                using T = std::decay_t<decltype(ev)>;
                if constexpr (std::is_same_v<T, cli::Scanning>) {
                    events.emplace_back("scanning");
                } else if constexpr (std::is_same_v<T, cli::Found>) {
                    events.emplace_back("found");
                } else if constexpr (std::is_same_v<T, cli::Authenticating>) {
                    events.emplace_back("authenticating");
                } else if constexpr (std::is_same_v<T, cli::Authenticated>) {
                    events.emplace_back("authenticated");
                } else if constexpr (std::is_same_v<T, cli::NetworkSeen>) {
                    events.push_back("network_seen:" + ev.ssid);
                } else if constexpr (std::is_same_v<T, cli::Connecting>) {
                    events.emplace_back("connecting");
                } else if constexpr (std::is_same_v<T, cli::WifiFailed>) {
                    events.push_back("wifi_failed:" + ev.failure.code);
                } else {
                    events.emplace_back("reconnecting");
                }
            },
            e);
    }
    std::optional<std::string> choose_network(const std::vector<Network>& n) override {
        offered = n;
        return network_choice;
    }
    std::optional<Secret> password(std::string_view /*ssid*/) override {
        if (passwords.empty()) {
            return std::nullopt;
        }
        Secret s(passwords.front());
        passwords.pop_front();
        return s;
    }
    bool retry(const cli::Failure& /*f*/) override {
        if (retries.empty()) {
            return false;
        }
        const bool r = retries.front();
        retries.pop_front();
        return r;
    }
    [[nodiscard]] bool saw(std::string_view e) const { return std::ranges::find(events, e) != events.end(); }
};

cli::EngineConfig fast() {
    return cli::EngineConfig{.find_timeout = std::chrono::milliseconds(3'000),
                             .reply_timeout = std::chrono::milliseconds(10'000),
                             .wifi_timeout = std::chrono::milliseconds(10'000),
                             .bye_timeout = std::chrono::milliseconds(3'000),
                             .reconnect_attempts = 3};
}

cli::Job job(std::string_view code = kCode) {
    return cli::Job{.label = Label::make("3F9A2C", code).value(),
                    .ssid = std::string(kSsid),
                    .security = Security::Wpa2,
                    .country = std::string("GB"),
                    .hidden = false};
}

cli::Outcome run(SimCompute& gw, const cli::Job& j, ScriptUi& ui) {
    cli::SimRadio radio({gw.port()});
    cli::Engine engine(radio, anchor(), fast(), [] { return kNow; });
    return engine.run(j, ui);
}

} // namespace

TEST(Engine, ProvisionsTheComputeAndReturnsAVerifiableReceipt) {
    SimCompute gw;
    ScriptUi ui;
    ui.passwords = {std::string(kPsk)};
    const auto out = run(gw, job(), ui);
    ASSERT_TRUE(out.ok) << (out.failure ? out.failure->code + ": " + out.failure->detail : "");
    EXPECT_TRUE(out.confirmed);
    EXPECT_EQ(ui.events, (std::vector<std::string>{"scanning", "found", "authenticating", "authenticated",
                                                   "network_seen:" + std::string(kSsid), "connecting"}));
    const auto& r = *out.receipt;
    EXPECT_TRUE(
        configurator::verify_receipt(anchor(), r.cert_der, r.transcript_hash, r.body_bytes, r.sig_der, "3F9A2C", kNow)
            .has_value());
    EXPECT_FALSE(contains(cli::receipt_json(r, kNow), kPsk)) << "a receipt holds no password";
    EXPECT_FALSE(contains(cli::receipt_json(r, kNow), kCode)) << "nor the setup code";
}

TEST(Engine, WrongSetupCodeFailsWithAuthFailed) {
    SimCompute gw;
    ScriptUi ui;
    const auto out = run(gw, job("1111122222"), ui);
    ASSERT_FALSE(out.ok);
    EXPECT_EQ(out.failure->code, "auth_failed");
    EXPECT_NE(cli::message(*out.failure, "3F9A2C").find("Wrong setup code"), std::string::npos);
}

TEST(Engine, LockedOutComputeReportsWhenToTryAgain) {
    SimCompute gw(SimCompute::Mode::Normal, kNow + 240);
    ScriptUi ui;
    const auto out = run(gw, job(), ui);
    ASSERT_FALSE(out.ok);
    EXPECT_EQ(out.failure->code, "locked_out");
    ASSERT_TRUE(out.failure->retry_after.has_value());
    EXPECT_NE(cli::message(*out.failure, "3F9A2C").find("4 minutes"), std::string::npos);
}

TEST(Engine, MissingComputeIsNotFound) {
    cli::SimRadio radio({1}); // nothing listens on port 1
    cli::EngineConfig cfg = fast();
    cfg.find_timeout = std::chrono::milliseconds(300);
    cli::Engine engine(radio, anchor(), cfg, [] { return kNow; });
    ScriptUi ui;
    const auto out = engine.run(job(), ui);
    ASSERT_FALSE(out.ok);
    EXPECT_EQ(out.failure->code, "not_found");
    EXPECT_NE(cli::message(*out.failure, "3F9A2C").find("15 minutes"), std::string::npos);
}

TEST(Engine, WrongPasswordThenRetryInTheSameSession) {
    SimCompute gw;
    ScriptUi ui;
    ui.passwords = {"not-the-password", std::string(kPsk)};
    ui.retries = {true};
    const auto out = run(gw, job(), ui);
    ASSERT_TRUE(out.ok);
    EXPECT_TRUE(ui.saw("wifi_failed:wrong_password"));
    EXPECT_EQ(gw.failures(), 0U) << "the right code cleared the attempt counter";
}

TEST(Engine, ChoosesFromTheNetworksTheComputeSees) {
    SimCompute gw;
    ScriptUi ui;
    ui.network_choice = std::string(kSsid);
    ui.passwords = {std::string(kPsk)};
    cli::Job j = job();
    j.ssid.reset();
    j.security.reset(); // taken from the compute's scan
    const auto out = run(gw, j, ui);
    ASSERT_TRUE(out.ok);
    ASSERT_EQ(ui.offered.size(), 2U);
    EXPECT_EQ(ui.offered.at(0).ssid, kSsid);
}

TEST(Engine, LinkLostBeforeFinishIsConfirmedWithGetResult) {
    SimCompute gw(SimCompute::Mode::DropAfterResult);
    ScriptUi ui;
    ui.passwords = {std::string(kPsk)};
    const auto out = run(gw, job(), ui);
    ASSERT_TRUE(out.ok) << (out.failure ? out.failure->code + ": " + out.failure->detail : "");
    EXPECT_TRUE(out.confirmed) << "reconnected, fetched the result, sent finish, got bye";
    EXPECT_TRUE(ui.saw("reconnecting"));
    EXPECT_TRUE(out.receipt->body.ok);
}

TEST(Engine, ByeLostAfterCommitIsReportedAsProbablyCommitted) {
    SimCompute gw(SimCompute::Mode::SwallowBye);
    ScriptUi ui;
    ui.passwords = {std::string(kPsk)};
    const auto out = run(gw, job(), ui);
    ASSERT_TRUE(out.ok);
    EXPECT_FALSE(out.confirmed) << "no bye, and the compute stopped advertising";
    EXPECT_TRUE(ui.saw("reconnecting"));
}

TEST(Engine, EveryFailureCodeHasCatalogueText) {
    // Every reason a compute can sign has text (PROTOCOL §7.3).
    for (auto r = static_cast<std::uint8_t>(FailureReason::WrongPassword);
         r <= static_cast<std::uint8_t>(FailureReason::DeviceError); ++r) {
        const std::string_view code = to_string(static_cast<FailureReason>(r));
        EXPECT_NE(std::ranges::find(cli::catalogue_codes(), code), cli::catalogue_codes().end()) << code;
    }
    for (const std::string_view code : cli::catalogue_codes()) {
        cli::Failure f;
        f.code = std::string(code);
        const std::string text = cli::message(f, "3F9A2C");
        EXPECT_FALSE(text.starts_with("Failed:")) << code;
        EXPECT_EQ(text.find('{'), std::string::npos) << "unfilled placeholder in " << code;
    }
}
