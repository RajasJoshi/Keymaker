// keymaker-compute: the compute agent daemon and its client commands
// (docs/COMPUTE.md §10).
//
//   keymaker-compute run          the daemon (systemd starts it)
//   keymaker-compute status       print the state through the D-Bus service
//   keymaker-compute reset        back to unprovisioned (root or keymaker-admin)
//   keymaker-compute open-window  open the setup window, PROTOCOL §2.1 (root or keymaker-admin)
//
// The daemon is glue: system events go into compute::Agent, the Actions it
// returns are carried out by the BlueZ, NetworkManager and status adapters.

#include "bluez.hpp"
#include "glib.hpp"
#include "keymaker/compute/agent.hpp"
#include "keymaker/compute/files.hpp"
#include "nm.hpp"
#include "regdomain.hpp"
#include "status.hpp"

#include <algorithm>
#include <charconv>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <glib-unix.h>
#include <grp.h>
#include <map>
#include <memory>
#include <pwd.h>
#include <span>
#include <string>
#include <systemd/sd-daemon.h>
#include <unistd.h>

namespace keymaker::compute::glib {

namespace {

namespace fs = std::filesystem;

constexpr guint kDisconnectDelayMs = 500; // let queued notifications reach the central first

/// /etc/keymaker/compute.conf: "key = value" lines, '#' comments.
std::map<std::string, std::string> read_config(const fs::path& path) {
    std::map<std::string, std::string> out;
    std::ifstream in(path);
    std::string line;
    while (std::getline(in, line)) {
        const auto hash = line.find('#');
        if (hash != std::string::npos) {
            line.resize(hash);
        }
        const auto eq = line.find('=');
        if (eq == std::string::npos) {
            continue;
        }
        const auto strip = [](const std::string& s) {
            const auto b = s.find_first_not_of(" \t");
            const auto e = s.find_last_not_of(" \t\r");
            return b == std::string::npos ? std::string() : s.substr(b, e - b + 1);
        };
        out[strip(line.substr(0, eq))] = strip(line.substr(eq + 1));
    }
    return out;
}

/// A directory systemd passes (StateDirectory=, RuntimeDirectory=), used only
/// when it is an absolute path with no ".." component; otherwise the fixed
/// default. Normalised.
fs::path env_dir(const char* var, const char* fallback) {
    const char* v = std::getenv(var); // NOLINT(concurrency-mt-unsafe): read once at start, single-threaded
    if (v == nullptr || *v == '\0') {
        return fallback;
    }
    const fs::path p(v);
    if (!p.is_absolute() || std::ranges::any_of(p, [](const fs::path& part) { return part == ".."; })) {
        log("config_error", std::string(var) + " is not an absolute path; using " + fallback);
        return fallback;
    }
    return p.lexically_normal();
}

std::string boot_id() {
    std::ifstream in("/proc/sys/kernel/random/boot_id");
    std::string id;
    std::getline(in, id);
    return id;
}

class Daemon final : public BluezEvents, public NmEvents, public StatusEvents {
  public:
    explicit Daemon(Agent& agent) : agent_(agent) {}
    Daemon(const Daemon&) = delete;
    Daemon& operator=(const Daemon&) = delete;
    Daemon(Daemon&&) = delete;
    Daemon& operator=(Daemon&&) = delete;
    ~Daemon() override {
        if (timer_ != 0) {
            g_source_remove(timer_);
        }
    }

    void attach(Bluez* bluez, Nm* nm, StatusService* status) {
        bluez_ = bluez;
        nm_ = nm;
        status_ = status;
    }

    static Clock now() {
        timespec boot{};
        (void)clock_gettime(CLOCK_BOOTTIME, &boot);
        return Clock{.mono_ms = (static_cast<std::uint64_t>(boot.tv_sec) * 1000) +
                                (static_cast<std::uint64_t>(boot.tv_nsec) / 1'000'000),
                     .unix_s = static_cast<std::uint64_t>(std::time(nullptr))};
    }

    /// Carry out the agent's actions, then re-arm the timer.
    void run(Actions actions) {
        for (Action& a : actions) {
            std::visit([this](auto& act) { this->perform(act); }, a);
        }
        reschedule();
    }

    // BluezEvents
    bool allow_pairing(const std::string& device) override { return agent_.allow_pairing(device); }
    void on_connected(const std::string& device) override { run(agent_.on_connected(device, now())); }
    void on_disconnected(const std::string& device) override { run(agent_.on_disconnected(device, now())); }
    bool on_write(const std::string& device, ByteView chunk, std::size_t mtu) override {
        auto w = agent_.on_write(device, chunk, mtu, now());
        run(std::move(w.actions));
        return w.accepted;
    }
    Bytes on_read_info(const std::string& device) override { return agent_.info(device); }

    // NmEvents
    void on_scan_result(const Result<std::vector<Network>>& networks) override {
        run(agent_.on_scan_result(networks, now()));
    }
    void on_wifi_result(const WifiOutcome& outcome) override { run(agent_.on_wifi_result(outcome, now())); }
    void on_connectivity(bool up) override { run(agent_.on_connectivity(up, now())); }

    // StatusEvents
    void on_reset_requested() override { run(agent_.reset(now())); }
    void on_open_window_requested() override { run(agent_.open_setup_window(now())); }

  private:
    void perform(Notify& a) const { bluez_->notify(a.chunk); }
    void perform(Disconnect& a) {
        struct Ctx {
            Daemon* self = nullptr;
            std::string device;
        };
        g_timeout_add_full(
            G_PRIORITY_DEFAULT, kDisconnectDelayMs,
            [](gpointer data) -> gboolean {
                const auto* c = static_cast<Ctx*>(data);
                c->self->bluez_->disconnect(c->device);
                return G_SOURCE_REMOVE;
            },
            new Ctx{.self = this, .device = a.conn},                // NOLINT(cppcoreguidelines-owning-memory)
            [](gpointer data) { delete static_cast<Ctx*>(data); }); // NOLINT(cppcoreguidelines-owning-memory)
    }
    void perform(SetAdvertising& a) const { bluez_->set_advertising(a.on); }
    void perform(SetBluetooth& a) const { bluez_->set_powered(a.on); }
    void perform(RequestScan& /*a*/) const { nm_->scan(); }
    void perform(ApplyWifi& a) const {
        if (a.creds.country) {
            apply_country(*a.creds.country);
        }
        nm_->apply(a.creds);
    }
    void perform(CancelWifi& /*a*/) const { nm_->cancel(); }
    void perform(DeleteWifi& a) const {
        nm_->delete_connection(a.connection_uuid);
        nm_->watch(std::nullopt);
    }
    static void perform(SetCountry& a) { apply_country(a.country); }
    void perform(Publish& a) {
        status_->publish(a.status);
        if (a.status.state != LifecycleState::Unprovisioned && watched_ != agent_.connection_uuid()) {
            watched_ = agent_.connection_uuid();
            nm_->watch(watched_);
        }
    }
    void perform(Log& a) const {
        // KEYMAKER_STATE on every entry; KEYMAKER_OUTCOME on results, so
        // `journalctl KEYMAKER_EVENT=result` lists every provisioning outcome.
        log(a.event, a.detail, to_string(agent_.status().state), a.event == "result" ? a.detail : "");
    }

    static void apply_country(const std::string& country) {
        if (auto r = set_regulatory_domain(country); !r) {
            log("country_error", r.error().message()); // not fatal: the default domain still works
        }
    }

    void reschedule() {
        if (timer_ != 0) {
            g_source_remove(timer_);
            timer_ = 0;
        }
        const auto deadline = agent_.next_deadline_ms();
        if (!deadline) {
            return;
        }
        const std::uint64_t t = now().mono_ms;
        const auto delay = static_cast<guint>(std::min<std::uint64_t>(*deadline > t ? *deadline - t : 0, 3'600'000));
        timer_ = g_timeout_add(
            delay + 1,
            [](gpointer data) -> gboolean {
                auto* self = static_cast<Daemon*>(data);
                self->timer_ = 0;
                self->run(self->agent_.on_timer(now()));
                return G_SOURCE_REMOVE;
            },
            this);
    }

    Agent& agent_;
    Bluez* bluez_ = nullptr;
    Nm* nm_ = nullptr;
    StatusService* status_ = nullptr;
    guint timer_ = 0;
    std::optional<std::string> watched_;
};

int run_daemon() {
    const auto conf = read_config("/etc/keymaker/compute.conf");
    const auto setting = [&conf](const std::string& k) {
        const auto it = conf.find(k);
        return it == conf.end() ? std::string() : it->second;
    };
    const fs::path state_dir = env_dir("STATE_DIRECTORY", "/var/lib/keymaker");
    const fs::path run_dir = env_dir("RUNTIME_DIRECTORY", "/run/keymaker");

    auto identity = load_identity(state_dir / "identity");
    if (!identity) {
        log("fatal", identity.error().message());
        print_line(stderr, "keymaker-compute: " + identity.error().message());
        return 1;
    }
    Config cfg;
    if (const std::string hours = setting("retry_window_hours"); !hours.empty()) {
        // from_chars, not stoull: no exceptions (a typo must not abort the
        // daemon), and a bound so the multiplication cannot overflow.
        constexpr std::uint64_t kMaxHours = 24ULL * 365;
        std::uint64_t h = 0;
        const char* const last = std::to_address(hours.cend()); // no raw pointer arithmetic (Safe Buffers)
        const auto [end, ec] = std::from_chars(hours.data(), last, h);
        if (ec == std::errc{} && end == last && h >= 1 && h <= kMaxHours) {
            cfg.retry_window_ms = h * 3600 * 1000;
        } else {
            log("config_error", "retry_window_hours must be 1-8760; using the default 24");
        }
    }
    if (const std::string minutes = setting("setup_window_minutes"); !minutes.empty()) {
        std::uint64_t m = 0;
        const char* const last = std::to_address(minutes.cend());
        const auto [end, ec] = std::from_chars(minutes.data(), last, m);
        if (ec == std::errc{} && end == last && m >= 1 && m <= 60) { // PROTOCOL §2.1
            cfg.setup_window_ms = m * 60 * 1000;
        } else {
            log("config_error", "setup_window_minutes must be 1-60; using the default 15");
        }
    }
    FileAttemptStore attempts(state_dir / "attempts.json");
    FileStateStore store(state_dir / "state.json");
    Agent agent(*identity, attempts, store, boot_id(), cfg);

    GError* raw = nullptr;
    const ObjectPtr<GDBusConnection> bus(g_bus_get_sync(G_BUS_TYPE_SYSTEM, nullptr, &raw));
    const ErrorPtr err(raw);
    if (!bus) {
        log("fatal", "system bus: " + message(err.get()));
        return 1;
    }
    GMainLoop* loop = g_main_loop_new(nullptr, FALSE);
    Daemon daemon(agent);
    // The status service first: if its bus name cannot be taken, stop before
    // anything is registered with bluetoothd (systemd restarts us).
    auto status = StatusService::create(bus.get(), daemon, run_dir / "state.json", KEYMAKER_VERSION);
    if (!status) {
        log("fatal", status.error().message());
        print_line(stderr, "keymaker-compute: " + status.error().message());
        g_main_loop_unref(loop);
        return 1;
    }
    auto bluez = Bluez::create(bus.get(), (*identity)->device_id, setting("adapter"), daemon);
    auto nm = Nm::create(setting("wifi_interface"), daemon);
    if (!bluez || !nm) {
        const Error& e = !bluez ? bluez.error() : nm.error();
        log("fatal", e.message());
        print_line(stderr, "keymaker-compute: " + e.message());
        g_main_loop_unref(loop);
        return 1;
    }
    daemon.attach(bluez->get(), nm->get(), status->get());

    auto start = agent.start(Daemon::now());
    if (!start) {
        log("fatal", start.error().message()); // damaged state file: fail closed
        g_main_loop_unref(loop);
        return 1;
    }
    daemon.run(std::move(*start));

    const auto quit = [](gpointer l) -> gboolean {
        g_main_loop_quit(static_cast<GMainLoop*>(l));
        return G_SOURCE_REMOVE;
    };
    g_unix_signal_add(SIGTERM, quit, loop);
    g_unix_signal_add(SIGINT, quit, loop);

    // If bluetoothd or NetworkManager goes away (crash, restart), it forgets
    // our GATT application, advertisement, agent and device handles. Exit with
    // an error: systemd restarts us (Restart=on-failure) and everything is
    // registered again from scratch. Planned restarts are covered by
    // PartOf= in the unit file.
    struct Lost {
        GMainLoop* loop = nullptr;
        int exit_code = 0;
    } lost{.loop = loop, .exit_code = 0};
    const auto vanished = [](GDBusConnection* /*c*/, const gchar* name, gpointer data) {
        auto* l = static_cast<Lost*>(data);
        log("dependency_lost", std::string(name) + " left the system bus; exiting so systemd restarts us");
        l->exit_code = 1;
        g_main_loop_quit(l->loop);
    };
    const guint watch_bluez = g_bus_watch_name_on_connection(bus.get(), "org.bluez", G_BUS_NAME_WATCHER_FLAGS_NONE,
                                                             nullptr, vanished, &lost, nullptr);
    const guint watch_nm = g_bus_watch_name_on_connection(
        bus.get(), "org.freedesktop.NetworkManager", G_BUS_NAME_WATCHER_FLAGS_NONE, nullptr, vanished, &lost, nullptr);
    (void)sd_notify(0, "READY=1");
    g_main_loop_run(loop);
    (void)sd_notify(0, "STOPPING=1");
    g_bus_unwatch_name(watch_bluez);
    g_bus_unwatch_name(watch_nm);
    g_main_loop_unref(loop);
    return lost.exit_code;
}

/// keymaker-compute status / reset / open-window: clients of the daemon's D-Bus service.
enum class ClientCmd : std::uint8_t { Status, Reset, OpenWindow };

int run_client(ClientCmd cmd) {
    GError* raw = nullptr;
    const ObjectPtr<GDBusConnection> bus(g_bus_get_sync(G_BUS_TYPE_SYSTEM, nullptr, &raw));
    if (!bus) {
        const ErrorPtr err(raw);
        print_line(stderr, "keymaker-compute: system bus: " + message(err.get()));
        return 1;
    }
    const bool status = cmd == ClientCmd::Status;
    const char* method = "GetAll";
    if (cmd == ClientCmd::Reset) {
        method = "Reset";
    } else if (cmd == ClientCmd::OpenWindow) {
        method = "OpenSetupWindow";
    }
    const VariantPtr reply(g_dbus_connection_call_sync(
        bus.get(), kStatusName, kStatusPath, status ? "org.freedesktop.DBus.Properties" : kStatusInterface, method,
        status ? g_variant_new("(s)", kStatusInterface) : nullptr, // NOLINT(cppcoreguidelines-pro-type-vararg)
        nullptr, G_DBUS_CALL_FLAGS_NONE, 10'000, nullptr, &raw));
    const ErrorPtr err(raw);
    if (!reply) {
        // The D-Bus policy (COMPUTE.md §8) lets only root and the keymaker /
        // keymaker-admin groups in: say so instead of the raw bus error.
        if (err && g_error_matches(err.get(), G_DBUS_ERROR, G_DBUS_ERROR_ACCESS_DENIED) != FALSE) {
            print_line(stderr, status ? "keymaker-compute: not allowed: run it with sudo, or add your user to the "
                                        "keymaker or keymaker-admin group (then log in again)"
                                      : "keymaker-compute: not allowed: run it with sudo, or add your user to the "
                                        "keymaker-admin group (then log in again)");
            return 1;
        }
        print_line(stderr, "keymaker-compute: " + message(err.get()));
        return 1;
    }
    if (cmd == ClientCmd::Reset) {
        print_line(stdout, "Reset: the compute is unprovisioned and its setup window is open.");
        return 0;
    }
    if (cmd == ClientCmd::OpenWindow) {
        print_line(stdout,
                   "If the compute is unprovisioned, its setup window is now open (see status: SetupWindowOpen).");
        return 0;
    }
    const CharPtr text(g_variant_print(reply.get(), FALSE));
    print_line(stdout, text.get());
    return 0;
}

/// keymaker-compute enroll --device-id ID [--key-uri URI] [--out FILE]  (R18)
int run_enroll(std::span<char*> args) {
    std::string device_id;
    std::optional<std::string> key_uri;
    std::optional<fs::path> out;
    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string_view a(args[i]);
        if (i + 1 >= args.size()) {
            print_line(stderr, "keymaker-compute enroll: " + std::string(a) + " needs a value");
            return 2;
        }
        if (a == "--device-id") {
            device_id = args[++i];
        } else if (a == "--key-uri") {
            key_uri = args[++i];
        } else if (a == "--out") {
            out = args[++i];
        } else {
            print_line(stderr, "usage: keymaker-compute enroll --device-id ID [--key-uri URI] [--out FILE]");
            return 2;
        }
    }
    const fs::path dir = env_dir("STATE_DIRECTORY", "/var/lib/keymaker") / "identity";
    auto csr = enroll(dir, device_id, key_uri);
    if (!csr) {
        print_line(stderr, "keymaker-compute: " + csr.error().message());
        return 1;
    }
    // Run as root by the installer: hand the identity to the agent's user.
    if (::geteuid() == 0) {
        // NOLINTNEXTLINE(concurrency-mt-unsafe): a one-shot, single-threaded command
        if (const passwd* pw = ::getpwnam("keymaker"); pw != nullptr) {
            for (const fs::path& p : {dir, dir / "device-id", dir / (key_uri ? "device.key.uri" : "device.key")}) {
                (void)::chown(p.c_str(), pw->pw_uid, pw->pw_gid);
            }
        }
    }
    if (out) {
        if (auto w = atomic_write(*out, as_bytes(*csr), 0644); !w) {
            print_line(stderr, "keymaker-compute: " + w.error().message());
            return 1;
        }
    } else {
        std::string_view pem(*csr);
        if (pem.ends_with('\n')) {
            pem.remove_suffix(1); // print_line adds it back
        }
        print_line(stdout, pem);
    }
    print_line(stderr, "Enrolled: the key stays on this compute. Send the certificate request to the factory\n"
                       "(keymaker factory personalize --csr FILE), then copy device.crt and verifier.json\n"
                       "back into " +
                           dir.string() + ".");
    return 0;
}

} // namespace

} // namespace keymaker::compute::glib

// NOLINTNEXTLINE(bugprone-exception-escape): only allocation failure can throw here; terminating is right then
int main(int argc, char** argv) {
    // C-interop: argv has exactly argc entries.
#pragma clang unsafe_buffer_usage begin
    const std::span<char*> args(argv, static_cast<std::size_t>(argc));
#pragma clang unsafe_buffer_usage end
    const std::string_view cmd = args.size() > 1 ? std::string_view(args[1]) : std::string_view("run");
    if (cmd == "run") {
        return keymaker::compute::glib::run_daemon();
    }
    using keymaker::compute::glib::ClientCmd;
    if (cmd == "status") {
        return keymaker::compute::glib::run_client(ClientCmd::Status);
    }
    if (cmd == "reset") {
        return keymaker::compute::glib::run_client(ClientCmd::Reset);
    }
    if (cmd == "open-window") {
        return keymaker::compute::glib::run_client(ClientCmd::OpenWindow);
    }
    if (cmd == "enroll") {
        return keymaker::compute::glib::run_enroll(args.subspan(2));
    }
    if (cmd == "--version") {
        keymaker::compute::glib::print_line(stdout, "keymaker-compute " KEYMAKER_VERSION);
        return 0;
    }
    keymaker::compute::glib::print_line(
        stderr, "usage: keymaker-compute [run | status | reset | open-window | enroll | --version]");
    return 2;
}
