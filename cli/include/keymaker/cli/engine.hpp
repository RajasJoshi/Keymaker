// The provisioning engine (ARCHITECTURE §2.1): one complete job against one
// compute. Scan, connect, pair, handshake, network choice, set_wifi, signed
// result, finish; and when the link drops before `bye`, reconnect and confirm
// with get_result (PROTOCOL §7.4, §7.6).
//
// It never prints and never puts a secret in an event: front ends (the CLI
// wizard, JSON mode, a later GUI) show the events and answer the questions
// through Ui. Failures carry a code; catalogue.hpp turns it into the text the
// technician reads, the same in every front end.
#pragma once

#include "keymaker/cert.hpp"
#include "keymaker/cli/radio.hpp"
#include "keymaker/configurator.hpp"
#include "keymaker/label.hpp"
#include "keymaker/wifi.hpp"

#include <chrono>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <variant>
#include <vector>

namespace keymaker::cli {

/// What to do: the label, and as much of the network as is known in advance.
struct Job {
    Label label;
    std::optional<std::string> ssid;  // nullopt: ask, from the networks the compute sees
    std::optional<Security> security; // nullopt: as the compute's scan reports it
    std::optional<std::string> country;
    bool hidden = false;
};

/// Why a job stopped. `code` is a message-catalogue key (catalogue.hpp).
struct Failure {
    std::string code;
    std::optional<std::uint32_t> attempts_left; // auth_failed
    std::optional<std::uint64_t> retry_after;   // locked_out, seconds
    std::optional<std::string> ssid;            // Wi-Fi failures
    std::string detail;                         // diagnostic text for logs, never a secret
    bool retryable = false;                     // a Wi-Fi failure: the same session can try again
};

// ----------------------------------------------------------------- events (no secrets)
struct Scanning {
    std::string device_id;
};
struct Found {
    std::string device_id;
    int rssi = 0;
};
struct Authenticating {};
/// The compute proved it is genuine and holds this label's code.
struct Authenticated {
    std::string device_id;
};
/// The job's network (given in advance) is in the compute's scan.
struct NetworkSeen {
    std::string ssid;
    std::uint8_t signal = 0; // 0-100
};
struct Connecting {
    std::string ssid;
};
/// A signed Wi-Fi failure (wrong password, network not found…); Ui::retry follows.
struct WifiFailed {
    Failure failure;
};
/// The link dropped before `bye`: reconnecting to confirm (PROTOCOL §7.4).
struct Reconnecting {};
using Event =
    std::variant<Scanning, Found, Authenticating, Authenticated, NetworkSeen, Connecting, WifiFailed, Reconnecting>;

/// The front end: shows events, answers questions.
class Ui {
  public:
    Ui() = default;
    Ui(const Ui&) = delete;
    Ui& operator=(const Ui&) = delete;
    Ui(Ui&&) = delete;
    Ui& operator=(Ui&&) = delete;
    virtual ~Ui() = default;

    virtual void on_event(const Event& e) = 0;
    /// Pick a network from what the compute sees; nullopt cancels.
    virtual std::optional<std::string> choose_network(const std::vector<Network>& networks) = 0;
    /// The Wi-Fi password for `ssid`; nullopt cancels.
    virtual std::optional<Secret> password(std::string_view ssid) = 0;
    /// After a retryable failure: try again (asks for the password again)?
    virtual bool retry(const Failure& f) = 0;
};

struct Outcome {
    bool ok = false;
    /// ok && !confirmed: the compute joined and stopped advertising, but its
    /// `bye` never arrived; it most likely committed (PROTOCOL §7.4).
    bool confirmed = false;
    std::optional<configurator::SignedResult> receipt;
    std::optional<Failure> failure;
};

struct EngineConfig {
    std::chrono::milliseconds find_timeout{20'000};
    std::chrono::milliseconds reply_timeout{30'000};
    std::chrono::milliseconds wifi_timeout{90'000};
    std::chrono::milliseconds bye_timeout{10'000};
    int reconnect_attempts = 3;
};

class Engine {
  public:
    /// `now` returns Unix seconds (certificate validity); injectable for tests.
    Engine(Radio& radio, cert::TrustAnchor anchor, EngineConfig cfg = {}, std::function<std::uint64_t()> now = nullptr);

    Outcome run(const Job& job, Ui& ui);

  private:
    struct Session;
    struct NetChoice {
        std::string ssid;
        Security security = Security::Wpa2;
    };
    std::optional<Failure> open_session(const Label& label, Ui& ui, Session& s);
    std::expected<NetChoice, Failure> pick_network(const Job& job, Ui& ui, Session& s) const;
    std::expected<configurator::SignedResult, Failure> join(const Job& job, const NetChoice& net, Ui& ui,
                                                            Session& s) const;
    Outcome confirm_after_lost_link(const Job& job, Ui& ui, configurator::SignedResult receipt);

    Radio& radio_;
    cert::TrustAnchor anchor_;
    EngineConfig cfg_;
    std::function<std::uint64_t()> now_;
};

} // namespace keymaker::cli
