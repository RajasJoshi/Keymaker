// The compute agent core (docs/COMPUTE.md §2, §3, §6).
//
// Sans-IO, like the sessions in keymaker_core: the adapters (BlueZ,
// NetworkManager, D-Bus status service) turn system events into calls on
// Agent and carry out the Actions it returns. The agent owns the lifecycle
// (unprovisioned / provisioned / offline), the one-session-at-a-time rule,
// chunking, the session timers and the Wi-Fi request bookkeeping. All
// protocol logic stays in device::DeviceSession.
#pragma once

#include "keymaker/bytes.hpp"
#include "keymaker/chunk.hpp"
#include "keymaker/compute/state.hpp"
#include "keymaker/device.hpp"
#include "keymaker/error.hpp"
#include "keymaker/wifi.hpp"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <variant>
#include <vector>

namespace keymaker::compute {

/// Identifies one BLE connection (the BlueZ device object path).
using ConnId = std::string;

/// Time as the agent sees it. `mono_ms` is CLOCK_BOOTTIME in milliseconds: it
/// drives the timers, never goes backwards, and gives the result's uptime_s.
/// `unix_s` drives the attempt counter (guarded by last_seen in the core).
struct Clock {
    std::uint64_t mono_ms = 0;
    std::uint64_t unix_s = 0;
};

/// Timeouts (PROTOCOL §2.3, §12; COMPUTE.md §3).
struct Config {
    std::uint64_t handshake_ms = 30'000;
    std::uint64_t idle_ms = 120'000;
    std::uint64_t session_ms = 600'000;
    std::uint64_t wifi_connect_ms = 45'000;
    std::uint64_t retry_window_ms = 24ULL * 3600 * 1000;
    /// PROTOCOL §2.1: how long setup is accepted after boot, reset or a local request.
    std::uint64_t setup_window_ms = 15ULL * 60 * 1000;
    /// PROTOCOL §7.4: how long a joined network waits for `finish` before rollback.
    std::uint64_t failsafe_ms = 5ULL * 60 * 1000;
};

/// Snapshot for the status interface (ARCHITECTURE §3.2). No secrets.
struct StatusSnapshot {
    LifecycleState state = LifecycleState::Unprovisioned;
    std::string device_id;
    bool session_active = false;
    bool setup_window_open = false; // PROTOCOL §2.1
    std::optional<ResultBody> last_result;

    bool operator==(const StatusSnapshot&) const = default;
};

// ----------------------------------------------------------------- actions

/// Send one chunk as a TX notification.
struct Notify {
    ConnId conn;
    Bytes chunk;
};
/// Disconnect this central (after the notifications queued before it).
struct Disconnect {
    ConnId conn;
};
struct SetAdvertising {
    bool on = false;
};
/// Power the Bluetooth adapter (and the GATT application) on or off.
struct SetBluetooth {
    bool on = false;
};
struct RequestScan {};
/// Join this network. The adapter applies the country first, replaces any
/// connection Keymaker made before, and answers with Agent::on_wifi_result().
struct ApplyWifi {
    WifiCredentials creds;
};
/// Abandon the connection attempt in progress (timeout or disconnection).
struct CancelWifi {};
/// Delete the NetworkManager connection Keymaker created (reset).
struct DeleteWifi {
    std::string connection_uuid;
};
/// Set the regulatory domain (at start, when provisioned with a country).
struct SetCountry {
    std::string country;
};
/// The status changed: update D-Bus properties, the state file and the target.
struct Publish {
    StatusSnapshot status;
};
/// Something worth a journal entry. Never contains secrets.
struct Log {
    std::string event;
    std::string detail;
};

using Action = std::variant<Notify, Disconnect, SetAdvertising, SetBluetooth, RequestScan, ApplyWifi, CancelWifi,
                            DeleteWifi, SetCountry, Publish, Log>;
using Actions = std::vector<Action>;

/// What NetworkManager reported for an ApplyWifi. The agent adds device_id,
/// ssid, boot_id and uptime_s to build the signed result body.
struct WifiOutcome {
    bool ok = false;
    std::optional<std::string> ip;
    std::optional<std::string> gateway;
    std::optional<bool> gateway_reachable;
    std::optional<FailureReason> reason; // set when !ok
    std::optional<std::string> connection_uuid;
};

/// Answer to a write on RX.
struct WriteOutcome {
    /// false: refuse the write with an ATT error (not the session's central).
    bool accepted = true;
    Actions actions;
};

class Agent {
  public:
    /// `boot_id` is /proc/sys/kernel/random/boot_id, reported in results.
    Agent(std::shared_ptr<const device::DeviceIdentity> id, device::AttemptStore& attempts, StateStore& store,
          std::string boot_id, Config cfg = {});

    /// Load the persisted state and return the initial actions. Fails if the
    /// state file is damaged (fail closed: no advertising).
    Result<Actions> start(Clock now);

    /// Pairing is allowed only while unprovisioned with the setup window open,
    /// and only for the central in session (or any central when there is none).
    [[nodiscard]] bool allow_pairing(const ConnId& conn) const;
    Actions on_connected(const ConnId& conn, Clock now);
    Actions on_disconnected(const ConnId& conn, Clock now);
    WriteOutcome on_write(const ConnId& conn, ByteView chunk, std::size_t mtu, Clock now);
    /// The INFO characteristic for this central (PROTOCOL §2.2, §2.3).
    [[nodiscard]] Bytes info(const ConnId& conn) const;

    Actions on_scan_result(const Result<std::vector<Network>>& networks, Clock now);
    Actions on_wifi_result(const WifiOutcome& outcome, Clock now);
    /// Keymaker's connection went up or down (provisioned / offline only).
    Actions on_connectivity(bool up, Clock now);
    /// Call at (or after) next_deadline().
    Actions on_timer(Clock now);
    [[nodiscard]] std::optional<std::uint64_t> next_deadline_ms() const;

    /// Back to unprovisioned (PROTOCOL §9). Keeps the identity and the attempt
    /// counter, and opens the setup window.
    Actions reset(Clock now);
    /// Open the setup window (PROTOCOL §2.1) on a local request. Ignored once
    /// provisioned: only reset() returns a compute to setup.
    Actions open_setup_window(Clock now);

    [[nodiscard]] StatusSnapshot status() const;
    /// The NetworkManager connection Keymaker owns, once provisioned.
    [[nodiscard]] const std::optional<std::string>& connection_uuid() const noexcept { return state_.connection_uuid; }

  private:
    enum class Pending : std::uint8_t { None, Scan, Wifi };
    struct Session {
        Session(ConnId c, std::shared_ptr<const device::DeviceIdentity> id, std::uint64_t now_ms);
        ConnId conn;
        device::DeviceSession dev;
        chunk::Reassembler rx;
        std::size_t mtu = chunk::kMinMtu;
        std::uint64_t started_ms = 0;
        std::uint64_t last_write_ms = 0;
        Pending pending = Pending::None;
        std::string wifi_ssid;
        std::optional<std::string> wifi_country;
        std::uint64_t wifi_deadline_ms = 0;
        // The last result sent in this session (from set_wifi or get_result)
        // was a success: `finish` commits it (PROTOCOL §7.4).
        bool success_sent = false;
        std::optional<std::string> success_uuid;
        std::optional<std::string> success_country;
    };
    /// A success that was sent but never acknowledged with `finish` (PROTOCOL
    /// §7.4): the connection stays up until the fail-safe, then rolls back.
    struct PendingJoin {
        std::string uuid;
        std::optional<std::string> country;
        std::uint64_t deadline_ms = 0;
    };

    /// Chunk and notify a message to the session's central. Returns false (and
    /// ends the session) if the message could not be built or chunked.
    bool send(const Result<Bytes>& msg, Actions& out);
    void handle_events(std::vector<device::DeviceEvent> events, Clock now, Actions& out);
    void handle_request(device::Request& req, Clock now, Actions& out);
    void finish_wifi(const WifiOutcome& outcome, Clock now, Actions& out);
    void end_session(const std::string& reason, Actions& out, bool disconnect, bool commit = false);
    void open_window(Actions& out);
    void close_window(Actions& out);
    void roll_back(const std::string& why, Actions& out);
    /// When the setup window closes at the earliest: its own end, or the end
    /// of a pending fail-safe, whichever is later.
    [[nodiscard]] std::uint64_t window_end_ms() const;
    void become_provisioned(Actions& out);
    void set_state(LifecycleState st, Actions& out);
    void persist(Actions& out);

    std::shared_ptr<const device::DeviceIdentity> id_;
    device::AttemptStore& attempts_;
    StateStore& store_;
    std::string boot_id_;
    Config cfg_;
    PersistentState state_;
    std::optional<Session> session_;
    std::optional<std::uint64_t> down_since_ms_;
    bool started_ = false;
    std::uint64_t now_ms_ = 0; // the latest clock seen, for helpers without a Clock
    bool window_open_ = false;
    std::uint64_t window_until_ms_ = 0;
    std::optional<PendingJoin> pending_;
    /// The last result sent since boot or reset, for get_result (PROTOCOL §7.6).
    std::optional<ResultBody> last_sent_result_;
};

} // namespace keymaker::compute
