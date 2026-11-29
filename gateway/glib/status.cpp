#include "status.hpp"

#include "glib.hpp"
#include "keymaker/gateway/files.hpp"

#include <algorithm>
#include <grp.h>
#include <pwd.h>
#include <unistd.h>
#include <vector>

namespace keymaker::gateway::glib {

namespace {

constexpr const char* kXml = R"XML(
<node>
  <interface name="com.example.Keymaker1">
    <method name="Reset"/>
    <method name="OpenSetupWindow"/>
    <property name="State" type="s" access="read"/>
    <property name="DeviceId" type="s" access="read"/>
    <property name="SessionActive" type="b" access="read"/>
    <property name="SetupWindowOpen" type="b" access="read"/>
    <property name="LastResult" type="a{sv}" access="read"/>
    <property name="Version" type="s" access="read"/>
  </interface>
</node>)XML";

GVariant* result_dict(const std::optional<ResultBody>& r) {
    GVariantBuilder b;
    g_variant_builder_init(&b, G_VARIANT_TYPE("a{sv}"));
    if (r) {
        const auto add_s = [&b](const char* k, const std::string& v) {
            // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg)
            g_variant_builder_add(&b, "{sv}", k, g_variant_new_string(v.c_str()));
        };
        g_variant_builder_add(&b, "{sv}", "ok", g_variant_new_boolean(r->ok ? TRUE : FALSE)); // NOLINT
        add_s("device_id", r->device_id);
        add_s("ssid", r->ssid);
        if (r->ip) {
            add_s("ip", *r->ip);
        }
        if (r->gateway) {
            add_s("gateway", *r->gateway);
        }
        if (r->gateway_reachable) {
            g_variant_builder_add(&b, "{sv}", "gateway_reachable", // NOLINT(cppcoreguidelines-pro-type-vararg)
                                  g_variant_new_boolean(*r->gateway_reachable ? TRUE : FALSE));
        }
        if (r->reason) {
            add_s("reason", std::string(to_string(*r->reason)));
        }
        add_s("boot_id", r->boot_id);
        g_variant_builder_add(&b, "{sv}", "uptime_s", g_variant_new_uint64(r->uptime_s)); // NOLINT
    }
    return g_variant_builder_end(&b);
}

} // namespace

bool may_reset(std::uint32_t uid) {
    if (uid == 0) {
        return true;
    }
    std::vector<char> buf(16384);
    passwd pw{};
    passwd* pwp = nullptr;
    if (::getpwuid_r(uid, &pw, buf.data(), buf.size(), &pwp) != 0 || pwp == nullptr) {
        return false;
    }
    std::vector<char> gbuf(16384);
    group gr{};
    group* grp = nullptr;
    if (::getgrnam_r(kAdminGroup, &gr, gbuf.data(), gbuf.size(), &grp) != 0 || grp == nullptr) {
        return false; // no admin group: only root may reset
    }
    std::vector<gid_t> groups(256);
    int n = static_cast<int>(groups.size());
    if (::getgrouplist(pw.pw_name, pw.pw_gid, groups.data(), &n) < 0) {
        return false;
    }
    groups.resize(static_cast<std::size_t>(std::max(n, 0)));
    return std::ranges::find(groups, gr.gr_gid) != groups.end();
}

struct StatusService::Impl {
    GDBusConnection* bus = nullptr;
    StatusEvents* events = nullptr;
    std::filesystem::path state_file;
    std::string version;
    NodeInfoPtr node;
    guint registration = 0;
    bool owns_name = false;
    StatusSnapshot status;
    bool published = false;

    [[nodiscard]] GVariant* property(std::string_view name) const {
        if (name == "State") {
            return g_variant_new_string(std::string(to_string(status.state)).c_str());
        }
        if (name == "DeviceId") {
            return g_variant_new_string(status.device_id.c_str());
        }
        if (name == "SessionActive") {
            return g_variant_new_boolean(status.session_active ? TRUE : FALSE);
        }
        if (name == "SetupWindowOpen") {
            return g_variant_new_boolean(status.setup_window_open ? TRUE : FALSE);
        }
        if (name == "LastResult") {
            return result_dict(status.last_result);
        }
        if (name == "Version") {
            return g_variant_new_string(version.c_str());
        }
        return nullptr;
    }

    /// Reset() and OpenSetupWindow(): both reopen BLE provisioning, so both
    /// need root or keymaker-admin (ARCHITECTURE §3.4).
    void privileged_call(std::string_view method, const gchar* sender, GDBusMethodInvocation* inv) const {
        GError* raw = nullptr;
        // A call to the bus daemon itself: it never calls back into us, so a
        // synchronous call cannot deadlock.
        const VariantPtr reply(
            g_dbus_connection_call_sync(bus, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                                        "GetConnectionUnixUser", g_variant_new("(s)", sender), // NOLINT
                                        G_VARIANT_TYPE("(u)"), G_DBUS_CALL_FLAGS_NONE, 5000, nullptr, &raw));
        const ErrorPtr err(raw);
        guint32 uid = 0;
        if (reply) {
            g_variant_get(reply.get(), "(u)", &uid); // NOLINT(cppcoreguidelines-pro-type-vararg)
        }
        const bool reset = method == "Reset";
        if (!reply || !may_reset(uid)) {
            log(reset ? "reset_denied" : "open_window_denied", "uid " + std::to_string(uid));
            g_dbus_method_invocation_return_dbus_error(inv, "org.freedesktop.DBus.Error.AccessDenied",
                                                       reset
                                                           ? "Reset needs root or the keymaker-admin group"
                                                           : "OpenSetupWindow needs root or the keymaker-admin group");
            return;
        }
        log(reset ? "reset" : "open_window", "uid " + std::to_string(uid));
        g_dbus_method_invocation_return_value(inv, nullptr);
        if (reset) {
            events->on_reset_requested();
        } else {
            events->on_open_window_requested();
        }
    }

    void start_target() const {
        g_dbus_connection_call(
            bus, "org.freedesktop.systemd1", "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager",
            "StartUnit", g_variant_new("(ss)", "keymaker-provisioned.target", "replace"), // NOLINT
            nullptr, G_DBUS_CALL_FLAGS_NONE, 10'000, nullptr,
            [](GObject* src, GAsyncResult* res, gpointer /*data*/) {
                GError* e = nullptr;
                const VariantPtr r(g_dbus_connection_call_finish(G_DBUS_CONNECTION(src), res, &e));
                const ErrorPtr err(e);
                if (err) {
                    log("target_error", message(err.get()));
                }
            },
            nullptr);
    }
};

namespace {

void on_method(GDBusConnection* /*c*/, const gchar* sender, const gchar* /*path*/, const gchar* /*iface*/,
               const gchar* method, GVariant* /*params*/, GDBusMethodInvocation* inv, gpointer data) {
    const std::string_view m(method);
    if (m == "Reset" || m == "OpenSetupWindow") {
        static_cast<StatusService::Impl*>(data)->privileged_call(m, sender, inv);
        return;
    }
    g_dbus_method_invocation_return_dbus_error(inv, "org.freedesktop.DBus.Error.UnknownMethod", "unknown method");
}

GVariant* on_get_property(GDBusConnection* /*c*/, const gchar* /*sender*/, const gchar* /*path*/,
                          const gchar* /*iface*/, const gchar* name, GError** /*error*/, gpointer data) {
    return static_cast<StatusService::Impl*>(data)->property(name);
}

const GDBusInterfaceVTable kVTable = {
    .method_call = on_method, .get_property = on_get_property, .set_property = nullptr, .padding = {}};

} // namespace

StatusService::StatusService(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}

Result<std::unique_ptr<StatusService>> StatusService::create(GDBusConnection* bus, StatusEvents& events,
                                                             std::filesystem::path state_file, std::string version) {
    auto impl = std::make_unique<Impl>();
    impl->bus = bus;
    impl->events = &events;
    impl->state_file = std::move(state_file);
    impl->version = std::move(version);
    GError* raw = nullptr;
    impl->node.reset(g_dbus_node_info_new_for_xml(kXml, &raw));
    if (!impl->node) {
        const ErrorPtr err(raw);
        return fail(ErrorKind::Io, "introspection data: " + message(err.get()));
    }
    impl->registration = g_dbus_connection_register_object(
        bus, kStatusPath, g_dbus_node_info_lookup_interface(impl->node.get(), kStatusInterface), &kVTable, impl.get(),
        nullptr, &raw);
    if (impl->registration == 0) {
        const ErrorPtr err(raw);
        return fail(ErrorKind::Io, std::string("export ") + kStatusPath + ": " + message(err.get()));
    }
    // Take the name now and synchronously, so that failing to get it stops
    // startup and systemd restarts us (Restart=on-failure), instead of the
    // agent running without its status service. It fails when the bus policy
    // is not loaded yet (a fresh install races the dbus reload trigger) or
    // when a second agent already runs. A call to the bus daemon itself never
    // calls back into us, so it cannot deadlock.
    constexpr guint32 kDoNotQueue = 4;   // DBUS_NAME_FLAG_DO_NOT_QUEUE
    constexpr guint32 kPrimaryOwner = 1; // DBUS_REQUEST_NAME_REPLY_PRIMARY_OWNER
    const VariantPtr reply(
        g_dbus_connection_call_sync(bus, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                                    "RequestName", g_variant_new("(su)", kStatusName, kDoNotQueue), // NOLINT
                                    G_VARIANT_TYPE("(u)"), G_DBUS_CALL_FLAGS_NONE, 5000, nullptr, &raw));
    const ErrorPtr err(raw);
    guint32 result = 0;
    if (reply) {
        g_variant_get(reply.get(), "(u)", &result); // NOLINT(cppcoreguidelines-pro-type-vararg)
    }
    if (result != kPrimaryOwner) {
        // The exported object points at impl, which is about to be freed.
        g_dbus_connection_unregister_object(bus, impl->registration);
        return fail(ErrorKind::Io, !reply
                                       ? std::string("cannot own ") + kStatusName + ": " + message(err.get())
                                       : std::string(kStatusName) + " is owned by another process (a second agent?)");
    }
    impl->owns_name = true;
    log("status_ready", kStatusName);
    return std::unique_ptr<StatusService>(new StatusService(std::move(impl))); // private constructor
}

StatusService::~StatusService() {
    if (!impl_) {
        return;
    }
    if (impl_->owns_name) { // fire and forget: closing the connection would release it too
        g_dbus_connection_call(impl_->bus, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                               "ReleaseName", g_variant_new("(s)", kStatusName), nullptr, // NOLINT
                               G_DBUS_CALL_FLAGS_NONE, -1, nullptr, nullptr, nullptr);
    }
    if (impl_->registration != 0) {
        g_dbus_connection_unregister_object(impl_->bus, impl_->registration);
    }
}

void StatusService::publish(const StatusSnapshot& status) {
    Impl& s = *impl_;
    const bool became_provisioned =
        status.state == LifecycleState::Provisioned && (!s.published || s.status.state != LifecycleState::Provisioned);
    s.status = status;
    s.published = true;

    GVariantBuilder changed;
    g_variant_builder_init(&changed, G_VARIANT_TYPE("a{sv}"));
    for (const char* name : {"State", "DeviceId", "SessionActive", "SetupWindowOpen", "LastResult"}) {
        g_variant_builder_add(&changed, "{sv}", name, s.property(name)); // NOLINT(cppcoreguidelines-pro-type-vararg)
    }
    (void)g_dbus_connection_emit_signal(s.bus, nullptr, kStatusPath, "org.freedesktop.DBus.Properties",
                                        "PropertiesChanged",
                                        g_variant_new("(sa{sv}as)", kStatusInterface, &changed, nullptr), // NOLINT
                                        nullptr);

    // /run/keymaker/state.json for scripts (ARCHITECTURE §3.2): group-readable.
    if (auto w = atomic_write(s.state_file,
                              status_json(status.state, status.device_id, status.session_active,
                                          status.setup_window_open, status.last_result),
                              0640);
        !w) {
        log("state_file_error", w.error().message());
    }
    if (became_provisioned) {
        s.start_target();
    }
}

} // namespace keymaker::gateway::glib
