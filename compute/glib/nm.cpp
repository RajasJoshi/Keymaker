#include "nm.hpp"

#include "glib.hpp"

#include <NetworkManager.h>
#include <arpa/inet.h>
#include <array>
#include <cerrno>
#include <map>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace keymaker::compute::glib {

namespace {

constexpr int kScanWaitMs = 10'000;
constexpr int kPingTimeoutMs = 1'500;

std::string ssid_of(GBytes* ssid) {
    if (ssid == nullptr) {
        return {};
    }
    gsize n = 0;
    const gconstpointer p = g_bytes_get_data(ssid, &n);
    if (p == nullptr) {
        return {};
    }
    // C-interop: GLib returns (pointer, length) of the bytes it owns.
#pragma clang unsafe_buffer_usage begin
    return {static_cast<const char*>(p), n};
#pragma clang unsafe_buffer_usage end
}

/// PROTOCOL §7.1 security names from the access point's flags.
Security security_of(NMAccessPoint* ap) {
    const auto flags = nm_access_point_get_flags(ap);
    const auto wpa = nm_access_point_get_wpa_flags(ap);
    const auto rsn = nm_access_point_get_rsn_flags(ap);
    const auto any = static_cast<unsigned>(wpa) | static_cast<unsigned>(rsn);
    if ((any & NM_802_11_AP_SEC_KEY_MGMT_802_1X) != 0U) {
        return Security::Enterprise;
    }
    const bool sae = (static_cast<unsigned>(rsn) & NM_802_11_AP_SEC_KEY_MGMT_SAE) != 0U;
    const bool psk = (any & NM_802_11_AP_SEC_KEY_MGMT_PSK) != 0U;
    if (sae && psk) {
        return Security::Wpa2Wpa3;
    }
    if (sae) {
        return Security::Wpa3;
    }
    if (psk) {
        return Security::Wpa2;
    }
    if (any == 0U && (static_cast<unsigned>(flags) & NM_802_11_AP_FLAGS_PRIVACY) != 0U) {
        return Security::Wep;
    }
    return Security::Open;
}

/// COMPUTE.md §5.3: NetworkManager's reason for a failed activation.
FailureReason reason_of(guint reason) {
    switch (reason) {
    case NM_DEVICE_STATE_REASON_NO_SECRETS:
    case NM_DEVICE_STATE_REASON_SUPPLICANT_DISCONNECT:
        return FailureReason::WrongPassword;
    case NM_DEVICE_STATE_REASON_SSID_NOT_FOUND:
        return FailureReason::NetworkNotFound;
    case NM_DEVICE_STATE_REASON_IP_CONFIG_UNAVAILABLE:
    case NM_DEVICE_STATE_REASON_DHCP_START_FAILED:
    case NM_DEVICE_STATE_REASON_DHCP_ERROR:
    case NM_DEVICE_STATE_REASON_DHCP_FAILED:
        return FailureReason::NoIp;
    case NM_DEVICE_STATE_REASON_SUPPLICANT_TIMEOUT:
        return FailureReason::Timeout;
    default:
        return FailureReason::DeviceError;
    }
}

/// One ICMP echo to `ip` through an unprivileged ICMP socket (systemd's
/// default net.ipv4.ping_group_range allows it): no raw socket, no capability.
/// Runs on a GLib worker thread.
bool ping(const std::string& ip) {
    sockaddr_in to{};
    to.sin_family = AF_INET;
    if (::inet_pton(AF_INET, ip.c_str(), &to.sin_addr) != 1) {
        return false;
    }
    const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_ICMP);
    if (fd < 0) {
        return false;
    }
    // Echo request: type 8, code 0; the kernel fills the id and checksum.
    std::array<std::uint8_t, 16> echo{8, 0, 0, 0, 0, 0, 0, 1, 'k', 'e', 'y', 'm', 'a', 'k', 'e', 'r'};
    const auto* addr = reinterpret_cast<const sockaddr*>(&to); // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
    bool ok = ::sendto(fd, echo.data(), echo.size(), 0, addr, sizeof(to)) == static_cast<ssize_t>(echo.size());
    if (ok) {
        pollfd p{.fd = fd, .events = POLLIN, .revents = 0};
        ok = ::poll(&p, 1, kPingTimeoutMs) == 1 && ::recv(fd, echo.data(), echo.size(), 0) > 0 && echo[0] == 0;
    }
    (void)::close(fd);
    return ok;
}

} // namespace

struct Nm::Impl {
    ObjectPtr<NMClient> client;
    ObjectPtr<NMDevice> device;
    std::string iface;
    NmEvents* events = nullptr;

    bool scanning = false;
    gulong scan_handler = 0;
    guint scan_timeout = 0;

    unsigned generation = 0; // stale callbacks from an earlier attempt are ignored
    bool applying = false;
    std::string attempt_uuid;
    std::optional<std::string> watched;
    std::optional<bool> last_up;

    [[nodiscard]] NMDeviceWifi* wifi() const { return NM_DEVICE_WIFI(device.get()); }

    // ------------------------------------------------------------- scan

    void finish_scan() {
        if (!scanning) {
            return;
        }
        scanning = false;
        if (scan_handler != 0) {
            g_signal_handler_disconnect(device.get(), scan_handler);
            scan_handler = 0;
        }
        if (scan_timeout != 0) {
            g_source_remove(scan_timeout);
            scan_timeout = 0;
        }
        std::map<std::string, Network> best; // one entry per SSID, the strongest
        const GPtrArray* aps = nm_device_wifi_get_access_points(wifi());
        for (guint i = 0; aps != nullptr && i < aps->len; ++i) {
            auto* ap = static_cast<NMAccessPoint*>(ptr_at(aps, i));
            Network n{.ssid = ssid_of(nm_access_point_get_ssid(ap)),
                      .signal = nm_access_point_get_strength(ap),
                      .security = security_of(ap)};
            auto [it, inserted] = best.try_emplace(n.ssid, n);
            if (!inserted && n.signal > it->second.signal) {
                it->second = n;
            }
        }
        std::vector<Network> out;
        out.reserve(best.size());
        for (auto& [ssid, n] : best) {
            out.push_back(std::move(n));
        }
        events->on_scan_result(out);
    }

    // ------------------------------------------------------------- activation

    void finish_attempt(const WifiOutcome& outcome) {
        applying = false;
        if (!outcome.ok && !attempt_uuid.empty()) {
            remove(attempt_uuid); // a wrong password must not stay configured
            attempt_uuid.clear();
        }
        events->on_wifi_result(outcome);
    }

    void remove(const std::string& uuid) const {
        NMRemoteConnection* rc = nm_client_get_connection_by_uuid(client.get(), uuid.c_str());
        if (rc == nullptr) {
            return;
        }
        nm_remote_connection_delete_async(
            rc, nullptr,
            [](GObject* src, GAsyncResult* res, gpointer /*data*/) {
                GError* raw = nullptr;
                if (nm_remote_connection_delete_finish(NM_REMOTE_CONNECTION(src), res, &raw) == FALSE) {
                    const ErrorPtr err(raw);
                    log("nm_error", "delete connection: " + message(err.get()));
                }
            },
            nullptr);
    }

    void activated() {
        WifiOutcome o;
        o.ok = true;
        o.connection_uuid = attempt_uuid;
        NMIPConfig* ip4 = nm_device_get_ip4_config(device.get());
        if (ip4 != nullptr) {
            const GPtrArray* addrs = nm_ip_config_get_addresses(ip4);
            if (addrs != nullptr && addrs->len > 0) {
                o.ip = nm_ip_address_get_address(static_cast<NMIPAddress*>(ptr_at(addrs, 0)));
            }
            if (const char* gw = nm_ip_config_get_gateway(ip4); gw != nullptr) {
                o.gateway = gw;
            }
        }
        if (!o.ip) {
            WifiOutcome f;
            f.reason = FailureReason::NoIp;
            finish_attempt(f);
            return;
        }
        if (!o.gateway) {
            finish_attempt(o);
            return;
        }
        // Ping the router on a worker thread, then report on the main loop.
        struct Ctx {
            Impl* self = nullptr;
            unsigned gen = 0;
            WifiOutcome outcome;
        };
        auto* ctx = new Ctx{.self = this, .gen = generation, .outcome = o}; // NOLINT(cppcoreguidelines-owning-memory)
        GTask* task = g_task_new(
            nullptr, nullptr,
            [](GObject* /*src*/, GAsyncResult* res, gpointer data) {
                std::unique_ptr<Ctx> c(static_cast<Ctx*>(data));
                c->outcome.gateway_reachable = g_task_propagate_boolean(G_TASK(res), nullptr) == TRUE;
                if (c->self->applying && c->gen == c->self->generation) {
                    c->self->finish_attempt(c->outcome);
                }
            },
            ctx);
        g_task_set_task_data(
            task, new std::string(*o.gateway),                        // NOLINT(cppcoreguidelines-owning-memory)
            [](gpointer p) { delete static_cast<std::string*>(p); }); // NOLINT(cppcoreguidelines-owning-memory)
        g_task_run_in_thread(task, [](GTask* t, gpointer /*src*/, gpointer data, GCancellable* /*c*/) {
            g_task_return_boolean(t, ping(*static_cast<std::string*>(data)) ? TRUE : FALSE);
        });
        g_object_unref(task);
    }

    void on_device_state(guint new_state, guint reason) {
        if (applying) {
            NMActiveConnection* ac = nm_device_get_active_connection(device.get());
            const char* uuid = ac != nullptr ? nm_active_connection_get_uuid(ac) : nullptr;
            if (new_state == NM_DEVICE_STATE_ACTIVATED && uuid != nullptr && attempt_uuid == uuid) {
                activated();
            } else if (new_state == NM_DEVICE_STATE_FAILED) {
                WifiOutcome f;
                f.reason = reason_of(reason);
                finish_attempt(f);
            }
        }
        report_connectivity();
    }

    void report_connectivity() {
        if (!watched) {
            return;
        }
        NMActiveConnection* ac = nm_device_get_active_connection(device.get());
        const char* uuid = ac != nullptr ? nm_active_connection_get_uuid(ac) : nullptr;
        const bool up =
            nm_device_get_state(device.get()) == NM_DEVICE_STATE_ACTIVATED && uuid != nullptr && *watched == uuid;
        if (last_up != up) {
            last_up = up;
            events->on_connectivity(up);
        }
    }
};

namespace {

void on_state_changed(NMDevice* /*dev*/, guint new_state, guint /*old_state*/, guint reason, gpointer data) {
    static_cast<Nm::Impl*>(data)->on_device_state(new_state, reason);
}

void on_last_scan(GObject* /*obj*/, GParamSpec* /*spec*/, gpointer data) {
    static_cast<Nm::Impl*>(data)->finish_scan();
}

} // namespace

Nm::Nm(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}

Result<std::unique_ptr<Nm>> Nm::create(const std::string& interface, NmEvents& events) {
    GError* raw = nullptr;
    ObjectPtr<NMClient> client(nm_client_new(nullptr, &raw));
    const ErrorPtr err(raw);
    if (!client) {
        return fail(ErrorKind::Io, "NetworkManager is not available: " + message(err.get()));
    }
    NMDevice* found = nullptr;
    const GPtrArray* devs = nm_client_get_devices(client.get());
    for (guint i = 0; devs != nullptr && i < devs->len && found == nullptr; ++i) {
        auto* d = static_cast<NMDevice*>(ptr_at(devs, i));
        if (NM_IS_DEVICE_WIFI(d) && (interface.empty() || interface == nm_device_get_iface(d))) {
            found = d;
        }
    }
    if (found == nullptr) {
        return fail(ErrorKind::Io, interface.empty() ? "no Wi-Fi device" : "Wi-Fi device " + interface + " not found");
    }
    auto impl = std::make_unique<Impl>();
    impl->client = std::move(client);
    impl->device.reset(NM_DEVICE(g_object_ref(found)));
    impl->iface = nm_device_get_iface(found);
    impl->events = &events;
    g_signal_connect(impl->device.get(), "state-changed", callback(on_state_changed), impl.get()); // NOLINT
    return std::unique_ptr<Nm>(new Nm(std::move(impl))); // private constructor
}

Nm::~Nm() {
    if (impl_ && impl_->device) {
        g_signal_handlers_disconnect_by_data(impl_->device.get(), impl_.get());
    }
    if (impl_ && impl_->scan_timeout != 0) {
        g_source_remove(impl_->scan_timeout);
    }
}

void Nm::scan() {
    Impl& s = *impl_;
    if (s.scanning) {
        return;
    }
    s.scanning = true;
    // Results arrive later: wait for last-scan to change, at most kScanWaitMs.
    s.scan_handler = g_signal_connect(s.device.get(), "notify::" NM_DEVICE_WIFI_LAST_SCAN, // NOLINT
                                      callback(on_last_scan), &s);
    s.scan_timeout = g_timeout_add(
        kScanWaitMs,
        [](gpointer data) -> gboolean {
            auto* self = static_cast<Impl*>(data);
            self->scan_timeout = 0;
            self->finish_scan(); // whatever NetworkManager has by now
            return G_SOURCE_REMOVE;
        },
        &s);
    nm_device_wifi_request_scan_async(
        s.wifi(), nullptr,
        [](GObject* src, GAsyncResult* res, gpointer /*data*/) {
            GError* raw = nullptr;
            if (nm_device_wifi_request_scan_finish(NM_DEVICE_WIFI(src), res, &raw) == FALSE) {
                const ErrorPtr err(raw); // e.g. "scanning not allowed while already scanning": keep waiting
                log("nm_scan", message(err.get()));
            }
        },
        nullptr);
}

void Nm::apply(const WifiCredentials& creds) {
    Impl& s = *impl_;
    ++s.generation;
    if (!s.attempt_uuid.empty()) {
        s.remove(s.attempt_uuid); // a retry replaces Keymaker's previous attempt
    }
    const CharPtr uuid(nm_utils_uuid_generate());
    NMConnection* c = nm_simple_connection_new();

    NMSetting* con = nm_setting_connection_new();
    g_object_set(con, NM_SETTING_CONNECTION_ID, "Keymaker Wi-Fi", NM_SETTING_CONNECTION_UUID, uuid.get(), // NOLINT
                 NM_SETTING_CONNECTION_TYPE, NM_SETTING_WIRELESS_SETTING_NAME, NM_SETTING_CONNECTION_AUTOCONNECT, TRUE,
                 NM_SETTING_CONNECTION_INTERFACE_NAME, s.iface.c_str(), nullptr);
    nm_connection_add_setting(c, con);

    NMSetting* wifi = nm_setting_wireless_new();
    GBytes* ssid = g_bytes_new(creds.ssid.data(), creds.ssid.size());
    g_object_set(wifi, NM_SETTING_WIRELESS_SSID, ssid, NM_SETTING_WIRELESS_MODE, // NOLINT
                 NM_SETTING_WIRELESS_MODE_INFRA, NM_SETTING_WIRELESS_HIDDEN, creds.hidden ? TRUE : FALSE, nullptr);
    g_bytes_unref(ssid);
    nm_connection_add_setting(c, wifi);

    if (creds.security != Security::Open) {
        // wpa3 -> SAE. wpa2 and wpa2/wpa3 -> wpa-psk, for which NetworkManager
        // itself also enables SAE when the driver supports it (PROTOCOL §7.2).
        const char* key_mgmt = creds.security == Security::Wpa3 ? "sae" : "wpa-psk";
        // libnm needs a NUL-terminated string: build it in wiped memory.
        SecureBytes psk(creds.psk.bytes().begin(), creds.psk.bytes().end());
        psk.push_back(0);
        NMSetting* sec = nm_setting_wireless_security_new();
        g_object_set(sec, NM_SETTING_WIRELESS_SECURITY_KEY_MGMT, key_mgmt, // NOLINT
                     NM_SETTING_WIRELESS_SECURITY_PSK,
                     reinterpret_cast<const char*>(psk.data()), // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
                     NM_SETTING_WIRELESS_SECURITY_PSK_FLAGS, NM_SETTING_SECRET_FLAG_NONE, nullptr);
        nm_connection_add_setting(c, sec);
    }
    NMSetting* ip4 = nm_setting_ip4_config_new();
    g_object_set(ip4, NM_SETTING_IP_CONFIG_METHOD, NM_SETTING_IP4_CONFIG_METHOD_AUTO, nullptr); // NOLINT
    nm_connection_add_setting(c, ip4);
    NMSetting* ip6 = nm_setting_ip6_config_new();
    g_object_set(ip6, NM_SETTING_IP_CONFIG_METHOD, NM_SETTING_IP6_CONFIG_METHOD_AUTO, nullptr); // NOLINT
    nm_connection_add_setting(c, ip6);

    s.applying = true;
    s.attempt_uuid = uuid.get();
    struct Ctx {
        Impl* self = nullptr;
        unsigned gen = 0;
    };
    nm_client_add_and_activate_connection_async(
        s.client.get(), c, s.device.get(), nullptr, nullptr,
        [](GObject* src, GAsyncResult* res, gpointer data) {
            const std::unique_ptr<Ctx> ctx(static_cast<Ctx*>(data));
            GError* raw = nullptr;
            const ObjectPtr<NMActiveConnection> ac(
                nm_client_add_and_activate_connection_finish(NM_CLIENT(src), res, &raw));
            const ErrorPtr err(raw);
            if (!ac && ctx->self->applying && ctx->gen == ctx->self->generation) {
                log("nm_error", "activate: " + message(err.get()));
                WifiOutcome f;
                f.reason = FailureReason::DeviceError;
                ctx->self->finish_attempt(f);
            }
        },
        new Ctx{.self = &s, .gen = s.generation}); // NOLINT(cppcoreguidelines-owning-memory)
    g_object_unref(c);
}

void Nm::cancel() {
    Impl& s = *impl_;
    if (!s.applying) {
        return;
    }
    s.applying = false;
    ++s.generation;
    if (!s.attempt_uuid.empty()) {
        s.remove(s.attempt_uuid);
        s.attempt_uuid.clear();
    }
}

void Nm::delete_connection(const std::string& uuid) {
    impl_->remove(uuid);
}

void Nm::watch(std::optional<std::string> uuid) {
    impl_->attempt_uuid.clear(); // the session is over; this connection is now the compute's
    impl_->watched = std::move(uuid);
    impl_->last_up.reset();
    impl_->report_connectivity();
}

} // namespace keymaker::compute::glib
