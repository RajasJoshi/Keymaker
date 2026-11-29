#include "bluez.hpp"

#include "keymaker/constants.hpp"

#include <array>
#include <utility>
#include <vector>

namespace keymaker::gateway::glib {

namespace {

constexpr const char* kBluez = "org.bluez";
constexpr const char* kAppPath = "/com/example/keymaker";
constexpr const char* kServicePath = "/com/example/keymaker/service0";
constexpr const char* kRxPath = "/com/example/keymaker/service0/rx";
constexpr const char* kTxPath = "/com/example/keymaker/service0/tx";
constexpr const char* kInfoPath = "/com/example/keymaker/service0/info";
constexpr const char* kAdvPath = "/com/example/keymaker/adv0";
constexpr const char* kAgentPath = "/com/example/keymaker/agent";
constexpr int kCallTimeoutMs = 10'000;
/// PROTOCOL §7.4: Bluetooth goes off this long after `bye`, not at once: the
/// reply to the `finish` write and the `bye` notification must reach the
/// configurator first, and it gets time to disconnect (Stage 3 hardware test:
/// powering off inside the write handler failed the write with ATT error 0x0e).
constexpr guint kPowerOffDelayMs = 1500;

constexpr const char* kXml = R"XML(
<node>
  <interface name="org.freedesktop.DBus.ObjectManager">
    <method name="GetManagedObjects"><arg type="a{oa{sa{sv}}}" direction="out"/></method>
  </interface>
  <interface name="org.bluez.GattService1">
    <property name="UUID" type="s" access="read"/>
    <property name="Primary" type="b" access="read"/>
  </interface>
  <interface name="org.bluez.GattCharacteristic1">
    <method name="ReadValue"><arg type="a{sv}" direction="in"/><arg type="ay" direction="out"/></method>
    <method name="WriteValue"><arg type="ay" direction="in"/><arg type="a{sv}" direction="in"/></method>
    <method name="StartNotify"/>
    <method name="StopNotify"/>
    <property name="UUID" type="s" access="read"/>
    <property name="Service" type="o" access="read"/>
    <property name="Flags" type="as" access="read"/>
  </interface>
  <interface name="org.bluez.LEAdvertisement1">
    <method name="Release"/>
    <property name="Type" type="s" access="read"/>
    <property name="ServiceUUIDs" type="as" access="read"/>
    <property name="LocalName" type="s" access="read"/>
  </interface>
  <interface name="org.bluez.Agent1">
    <method name="Release"/>
    <method name="RequestPinCode"><arg type="o" direction="in"/><arg type="s" direction="out"/></method>
    <method name="DisplayPinCode"><arg type="o" direction="in"/><arg type="s" direction="in"/></method>
    <method name="RequestPasskey"><arg type="o" direction="in"/><arg type="u" direction="out"/></method>
    <method name="DisplayPasskey"><arg type="o" direction="in"/><arg type="u" direction="in"/><arg type="q" direction="in"/></method>
    <method name="RequestConfirmation"><arg type="o" direction="in"/><arg type="u" direction="in"/></method>
    <method name="RequestAuthorization"><arg type="o" direction="in"/></method>
    <method name="AuthorizeService"><arg type="o" direction="in"/><arg type="s" direction="in"/></method>
    <method name="Cancel"/>
  </interface>
</node>)XML";

struct Characteristic {
    const char* path;
    std::string_view uuid;
    std::vector<const char*> flags;
};

/// PROTOCOL §2.2: every characteristic needs an encrypted link (§2.5).
const std::array<Characteristic, 3>& characteristics() {
    static const std::array<Characteristic, 3> c{{
        {.path = kRxPath, .uuid = uuids::kRx, .flags = {"write", "encrypt-write"}},
        {.path = kTxPath, .uuid = uuids::kTx, .flags = {"notify", "encrypt-notify"}},
        {.path = kInfoPath, .uuid = uuids::kInfo, .flags = {"read", "encrypt-read"}},
    }};
    return c;
}

const Characteristic* find_characteristic(std::string_view path) {
    for (const auto& c : characteristics()) {
        if (path == c.path) {
            return &c;
        }
    }
    return nullptr;
}

GVariant* string_array(const std::vector<const char*>& items) {
    GVariantBuilder b;
    g_variant_builder_init(&b, G_VARIANT_TYPE("as"));
    for (const char* s : items) {
        g_variant_builder_add(&b, "s", s); // NOLINT(cppcoreguidelines-pro-type-vararg)
    }
    return g_variant_builder_end(&b);
}

/// a{sv} lookup helpers for the BlueZ options dictionaries.
std::string option_object(GVariant* options, const char* key) {
    const gchar* v = nullptr;
    if (g_variant_lookup(options, key, "&o", &v) == TRUE && v != nullptr) { // NOLINT(cppcoreguidelines-pro-type-vararg)
        return v;
    }
    return {};
}
/// RemoveDevice for a device that is already gone. Two removals can race at
/// the end of a session (the disconnection handler and the power-off sweep);
/// the second one finding nothing is the intended outcome, not an error.
bool already_removed(const std::string& what, const GError* e) {
    if (what != "org.bluez.Adapter1.RemoveDevice" || e == nullptr) {
        return false;
    }
    gchar* remote = g_dbus_error_get_remote_error(e);
    const bool gone = remote != nullptr && std::string_view(remote) == "org.bluez.Error.DoesNotExist";
    g_free(remote);
    return gone;
}
std::size_t option_u16(GVariant* options, const char* key, std::size_t fallback) {
    guint16 v = 0;
    if (g_variant_lookup(options, key, "q", &v) == TRUE) { // NOLINT(cppcoreguidelines-pro-type-vararg)
        return v;
    }
    return fallback;
}

} // namespace

struct Bluez::Impl {
    GDBusConnection* bus = nullptr;
    std::string device_id;
    std::string adapter_path;
    BluezEvents* events = nullptr;
    NodeInfoPtr node;
    std::vector<guint> registrations;
    guint signal_sub = 0;
    guint added_sub = 0;
    guint power_off_timer = 0;
    bool want_powered = false;
    bool want_adv = false;
    bool app_registered = false;
    bool adv_registered = false;
    bool adv_pending = false;

    GDBusInterfaceInfo* iface(const char* name) const { return g_dbus_node_info_lookup_interface(node.get(), name); }

    /// Asynchronous call; failures are logged. Asynchronous on purpose:
    /// bluetoothd calls back into our objects during RegisterApplication /
    /// RegisterAdvertisement, which would deadlock a synchronous call.
    void call(const std::string& path, const char* interface, const char* method, GVariant* params,
              void (*done)(Impl*, bool) = nullptr) {
        struct Ctx {
            Impl* self = nullptr;
            void (*done)(Impl*, bool) = nullptr;
            std::string what;
        };
        auto* ctx = new Ctx{.self = this,
                            .done = done,
                            .what = std::string(interface) + "." + method}; // NOLINT(cppcoreguidelines-owning-memory)
        g_dbus_connection_call(
            bus, kBluez, path.c_str(), interface, method, params, nullptr, G_DBUS_CALL_FLAGS_NONE, kCallTimeoutMs,
            nullptr,
            [](GObject* src, GAsyncResult* res, gpointer data) {
                std::unique_ptr<Ctx> c(static_cast<Ctx*>(data));
                GError* raw = nullptr;
                const VariantPtr reply(g_dbus_connection_call_finish(G_DBUS_CONNECTION(src), res, &raw));
                const ErrorPtr err(raw);
                if (err && !already_removed(c->what, err.get())) {
                    log("bluez_error", c->what + ": " + message(err.get()));
                }
                if (c->done != nullptr) {
                    c->done(c->self, !err);
                }
            },
            ctx);
    }

    void set_property(const std::string& path, const char* interface, const char* name, GVariant* value,
                      void (*done)(Impl*, bool) = nullptr) {
        call(path, "org.freedesktop.DBus.Properties", "Set",
             g_variant_new("(ssv)", interface, name, value), // NOLINT(cppcoreguidelines-pro-type-vararg)
             done);
    }

    void register_advertisement() {
        if (!want_adv || !app_registered || adv_registered || adv_pending) {
            return;
        }
        adv_pending = true;
        call(adapter_path, "org.bluez.LEAdvertisingManager1", "RegisterAdvertisement",
             g_variant_new("(o@a{sv})", kAdvPath, g_variant_new_array(G_VARIANT_TYPE("{sv}"), nullptr, 0)), // NOLINT
             [](Impl* self, bool ok) {
                 self->adv_pending = false;
                 self->adv_registered = ok;
                 if (ok && !self->want_adv) {
                     self->unregister_advertisement(); // turned off while registering
                 }
             });
    }

    void unregister_advertisement() {
        if (!adv_registered) {
            return;
        }
        adv_registered = false;
        call(adapter_path, "org.bluez.LEAdvertisingManager1", "UnregisterAdvertisement",
             g_variant_new("(o)", kAdvPath)); // NOLINT(cppcoreguidelines-pro-type-vararg)
    }

    // ------------------------------------------------------------- D-Bus objects

    GVariant* properties_of(const char* path, const char* interface) const {
        GVariantBuilder b;
        g_variant_builder_init(&b, G_VARIANT_TYPE("a{sv}"));
        const std::string_view p(path);
        if (std::string_view(interface) == "org.bluez.GattService1") {
            g_variant_builder_add(&b, "{sv}", "UUID", g_variant_new_string(uuids::kService.data())); // NOLINT
            g_variant_builder_add(&b, "{sv}", "Primary", g_variant_new_boolean(TRUE));               // NOLINT
        } else if (const Characteristic* c = find_characteristic(p)) {
            g_variant_builder_add(&b, "{sv}", "UUID", g_variant_new_string(std::string(c->uuid).c_str())); // NOLINT
            g_variant_builder_add(&b, "{sv}", "Service", g_variant_new_object_path(kServicePath));         // NOLINT
            g_variant_builder_add(&b, "{sv}", "Flags", string_array(c->flags));                            // NOLINT
        } else if (p == kAdvPath) {
            const std::string name = std::string(kNamePrefix) + device_id;
            g_variant_builder_add(&b, "{sv}", "Type", g_variant_new_string("peripheral"));             // NOLINT
            g_variant_builder_add(&b, "{sv}", "ServiceUUIDs", string_array({uuids::kService.data()})); // NOLINT
            g_variant_builder_add(&b, "{sv}", "LocalName", g_variant_new_string(name.c_str()));        // NOLINT
        }
        return g_variant_builder_end(&b);
    }

    [[nodiscard]] GVariant* managed_objects() const {
        GVariantBuilder objs;
        g_variant_builder_init(&objs, G_VARIANT_TYPE("a{oa{sa{sv}}}"));
        const auto add = [&objs, this](const char* path, const char* interface) {
            GVariantBuilder ifaces;
            g_variant_builder_init(&ifaces, G_VARIANT_TYPE("a{sa{sv}}"));
            g_variant_builder_add(&ifaces, "{s@a{sv}}", interface, properties_of(path, interface)); // NOLINT
            g_variant_builder_add(&objs, "{o@a{sa{sv}}}", path, g_variant_builder_end(&ifaces));    // NOLINT
        };
        add(kServicePath, "org.bluez.GattService1");
        for (const auto& c : characteristics()) {
            add(c.path, "org.bluez.GattCharacteristic1");
        }
        return g_variant_new("(@a{oa{sa{sv}}})", g_variant_builder_end(&objs)); // NOLINT
    }

    void method_call(const gchar* path, const gchar* interface, const gchar* method, GVariant* params,
                     GDBusMethodInvocation* inv) {
        const std::string_view i(interface);
        const std::string_view m(method);
        if (i == "org.freedesktop.DBus.ObjectManager" && m == "GetManagedObjects") {
            g_dbus_method_invocation_return_value(inv, managed_objects());
            return;
        }
        if (i == "org.bluez.GattCharacteristic1") {
            gatt_call(path, m, params, inv);
            return;
        }
        if (i == "org.bluez.Agent1") {
            agent_call(m, params, inv);
            return;
        }
        if (i == "org.bluez.LEAdvertisement1" && m == "Release") {
            adv_registered = false;
        }
        g_dbus_method_invocation_return_value(inv, nullptr);
    }

    void gatt_call(std::string_view path, std::string_view m, GVariant* params, GDBusMethodInvocation* inv) const {
        if (m == "WriteValue" && path == kRxPath) {
            GVariant* value = nullptr;
            GVariant* options = nullptr;
            g_variant_get(params, "(@ay@a{sv})", &value, &options); // NOLINT(cppcoreguidelines-pro-type-vararg)
            const VariantPtr v(value);
            const VariantPtr o(options);
            const std::string device = option_object(o.get(), "device");
            const std::size_t mtu = option_u16(o.get(), "mtu", 23);
            if (option_u16(o.get(), "offset", 0) != 0) {
                // A chunk always fits one ATT write (PROTOCOL §2.4); a long
                // (prepared) write would arrive in pieces we must not treat
                // as separate chunks.
                g_dbus_method_invocation_return_dbus_error(inv, "org.bluez.Error.InvalidOffset",
                                                           "chunks fit one write");
                return;
            }
            if (events->on_write(device, variant_bytes(v.get()), mtu)) {
                g_dbus_method_invocation_return_value(inv, nullptr);
            } else {
                // PROTOCOL §2.3: an ATT error to this central only.
                g_dbus_method_invocation_return_dbus_error(inv, "org.bluez.Error.InProgress",
                                                           "gateway is being set up by someone else");
            }
            return;
        }
        if (m == "ReadValue" && path == kInfoPath) {
            GVariant* options = nullptr;
            g_variant_get(params, "(@a{sv})", &options); // NOLINT(cppcoreguidelines-pro-type-vararg)
            const VariantPtr o(options);
            const Bytes info = events->on_read_info(option_object(o.get(), "device"));
            const std::size_t offset = std::min(option_u16(o.get(), "offset", 0), info.size());
            g_dbus_method_invocation_return_value(
                inv, g_variant_new("(@ay)", bytes_variant(ByteView(info).subspan(offset)))); // NOLINT
            return;
        }
        if (m == "StartNotify" || m == "StopNotify") {
            g_dbus_method_invocation_return_value(inv, nullptr);
            return;
        }
        g_dbus_method_invocation_return_dbus_error(inv, "org.bluez.Error.NotSupported", "not supported");
    }

    void agent_call(std::string_view m, GVariant* params, GDBusMethodInvocation* inv) const {
        if (m == "RequestAuthorization" || m == "RequestConfirmation" || m == "AuthorizeService") {
            const gchar* device = nullptr;
            g_variant_get_child(params, 0, "&o", &device); // NOLINT(cppcoreguidelines-pro-type-vararg)
            if (device != nullptr && events->allow_pairing(device)) {
                g_dbus_method_invocation_return_value(inv, nullptr); // Just Works, no prompt (PROTOCOL §2.5)
            } else {
                g_dbus_method_invocation_return_dbus_error(inv, "org.bluez.Error.Rejected", "busy");
            }
            return;
        }
        if (m == "Release" || m == "Cancel") {
            g_dbus_method_invocation_return_value(inv, nullptr);
            return;
        }
        // PIN / passkey methods: never used with NoInputNoOutput; a static or
        // label-derived passkey is forbidden (PROTOCOL §2.5).
        g_dbus_method_invocation_return_dbus_error(inv, "org.bluez.Error.Rejected", "no passkeys");
    }

    GVariant* get_property(const gchar* path, const gchar* interface, const gchar* name) const {
        const VariantPtr all(g_variant_ref_sink(properties_of(path, interface)));
        return g_variant_lookup_value(all.get(), name, nullptr);
    }

    /// A device BlueZ has not announced before arrives in one InterfacesAdded
    /// that already carries Connected = true; BlueZ sends no PropertiesChanged
    /// for an object it has not published yet. Since no device is kept between
    /// sessions (PROTOCOL §2.5), every configurator arrives this way (Stage 3
    /// hardware test). A repeated on_connected for the same device is harmless.
    void on_interfaces_added(GVariant* params) const {
        const gchar* path = nullptr;
        GVariant* ifaces = nullptr;
        g_variant_get(params, "(&o@a{sa{sv}})", &path, &ifaces); // NOLINT(cppcoreguidelines-pro-type-vararg)
        const VariantPtr owned(ifaces);
        if (!std::string_view(path).starts_with(adapter_path + "/")) {
            return;
        }
        const VariantPtr device(g_variant_lookup_value(owned.get(), "org.bluez.Device1", nullptr));
        gboolean connected = FALSE;
        if (device && g_variant_lookup(device.get(), "Connected", "b", &connected) == TRUE && // NOLINT
            connected == TRUE) {
            events->on_connected(path);
        }
    }

    void on_properties_changed(const gchar* path, GVariant* params) {
        if (!std::string_view(path).starts_with(adapter_path + "/")) {
            return;
        }
        GVariant* changed = nullptr;
        g_variant_get_child(params, 1, "@a{sv}", &changed); // NOLINT(cppcoreguidelines-pro-type-vararg)
        const VariantPtr c(changed);
        gboolean connected = FALSE;
        if (g_variant_lookup(c.get(), "Connected", "b", &connected) == FALSE) { // NOLINT
            return;
        }
        const std::string device(path);
        if (connected == TRUE) {
            events->on_connected(device);
        } else {
            events->on_disconnected(device);
            // No pairing data stays behind (PROTOCOL §2.5, GATEWAY.md §4.2).
            call(adapter_path, "org.bluez.Adapter1", "RemoveDevice",
                 g_variant_new("(o)", device.c_str())); // NOLINT(cppcoreguidelines-pro-type-vararg)
        }
    }
};

namespace {

void on_method(GDBusConnection* /*c*/, const gchar* /*sender*/, const gchar* path, const gchar* interface,
               const gchar* method, GVariant* params, GDBusMethodInvocation* inv, gpointer data) {
    static_cast<Bluez::Impl*>(data)->method_call(path, interface, method, params, inv);
}

GVariant* on_get_property(GDBusConnection* /*c*/, const gchar* /*sender*/, const gchar* path, const gchar* interface,
                          const gchar* name, GError** /*error*/, gpointer data) {
    return static_cast<Bluez::Impl*>(data)->get_property(path, interface, name);
}

void on_signal(GDBusConnection* /*c*/, const gchar* /*sender*/, const gchar* path, const gchar* /*iface*/,
               const gchar* /*signal*/, GVariant* params, gpointer data) {
    static_cast<Bluez::Impl*>(data)->on_properties_changed(path, params);
}

void on_added_signal(GDBusConnection* /*c*/, const gchar* /*sender*/, const gchar* /*path*/, const gchar* /*iface*/,
                     const gchar* /*signal*/, GVariant* params, gpointer data) {
    static_cast<Bluez::Impl*>(data)->on_interfaces_added(params);
}

const GDBusInterfaceVTable kVTable = {
    .method_call = on_method, .get_property = on_get_property, .set_property = nullptr, .padding = {}};

/// The object path of the adapter named `name` (or the first adapter).
Result<std::string> find_adapter(GDBusConnection* bus, const std::string& name) {
    GError* raw = nullptr;
    const VariantPtr reply(g_dbus_connection_call_sync(bus, kBluez, "/", "org.freedesktop.DBus.ObjectManager",
                                                       "GetManagedObjects", nullptr, G_VARIANT_TYPE("(a{oa{sa{sv}}})"),
                                                       G_DBUS_CALL_FLAGS_NONE, kCallTimeoutMs, nullptr, &raw));
    const ErrorPtr err(raw);
    if (!reply) {
        return fail(ErrorKind::Io, "BlueZ is not available: " + message(err.get()));
    }
    GVariantIter* objects = nullptr;
    g_variant_get(reply.get(), "(a{oa{sa{sv}}})", &objects); // NOLINT(cppcoreguidelines-pro-type-vararg)
    const gchar* path = nullptr;
    GVariant* ifaces = nullptr;
    std::string found;
    while (g_variant_iter_next(objects, "{&o@a{sa{sv}}}", &path, &ifaces) == TRUE) { // NOLINT
        const VariantPtr owned(ifaces);
        const VariantPtr adapter(g_variant_lookup_value(owned.get(), "org.bluez.Adapter1", nullptr));
        if (adapter && found.empty() && (name.empty() || std::string_view(path).ends_with("/" + name))) {
            found = path;
        }
    }
    g_variant_iter_free(objects);
    if (found.empty()) {
        return fail(ErrorKind::Io, name.empty() ? "no Bluetooth adapter" : "Bluetooth adapter " + name + " not found");
    }
    return found;
}

/// Remove devices under the adapter (PROTOCOL §2.5): at startup every paired
/// or bonded one, bonds a crash or power cut left behind mid-session
/// (`every` false); before powering off, every device (`every` true), because
/// BlueZ refuses RemoveDevice once the adapter is off (Stage 3 hardware test:
/// the configurator's bond stayed behind). Synchronous is safe: bluetoothd's
/// replies to GetManagedObjects and RemoveDevice never wait for us (only
/// RegisterApplication / RegisterAdvertisement do, and those are async).
void remove_devices(GDBusConnection* bus, const std::string& adapter_path, bool every) {
    GError* raw = nullptr;
    const VariantPtr reply(g_dbus_connection_call_sync(bus, kBluez, "/", "org.freedesktop.DBus.ObjectManager",
                                                       "GetManagedObjects", nullptr, G_VARIANT_TYPE("(a{oa{sa{sv}}})"),
                                                       G_DBUS_CALL_FLAGS_NONE, kCallTimeoutMs, nullptr, &raw));
    const ErrorPtr err(raw);
    if (!reply) {
        return; // find_adapter just succeeded; a failure here only skips the clean-up
    }
    GVariantIter* objects = nullptr;
    g_variant_get(reply.get(), "(a{oa{sa{sv}}})", &objects); // NOLINT(cppcoreguidelines-pro-type-vararg)
    const gchar* path = nullptr;
    GVariant* ifaces = nullptr;
    std::vector<std::string> leftovers;
    while (g_variant_iter_next(objects, "{&o@a{sa{sv}}}", &path, &ifaces) == TRUE) { // NOLINT
        const VariantPtr owned(ifaces);
        const VariantPtr device(g_variant_lookup_value(owned.get(), "org.bluez.Device1", nullptr));
        if (!device || !std::string_view(path).starts_with(adapter_path + "/")) {
            continue;
        }
        gboolean paired = FALSE;
        gboolean bonded = FALSE;
        (void)g_variant_lookup(device.get(), "Paired", "b", &paired); // NOLINT(cppcoreguidelines-pro-type-vararg)
        (void)g_variant_lookup(device.get(), "Bonded", "b", &bonded); // NOLINT(cppcoreguidelines-pro-type-vararg)
        if (every || paired == TRUE || bonded == TRUE) {
            leftovers.emplace_back(path);
        }
    }
    g_variant_iter_free(objects);
    for (const std::string& dev : leftovers) {
        GError* rm_raw = nullptr;
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg): GVariant's C API
        GVariant* params = g_variant_new("(o)", dev.c_str());
        const VariantPtr done(g_dbus_connection_call_sync(bus, kBluez, adapter_path.c_str(), "org.bluez.Adapter1",
                                                          "RemoveDevice", params, nullptr, G_DBUS_CALL_FLAGS_NONE,
                                                          kCallTimeoutMs, nullptr, &rm_raw));
        const ErrorPtr rm_err(rm_raw);
        if (rm_err && !already_removed("org.bluez.Adapter1.RemoveDevice", rm_err.get())) {
            log("bluez_error", "RemoveDevice: " + message(rm_err.get()));
        } else if (!every) {
            log("removed_leftover_bond", dev);
        }
    }
}

/// The delayed half of Bluez::set_powered(false).
gboolean power_off_after_delay(gpointer data) {
    auto* self = static_cast<Bluez::Impl*>(data);
    self->power_off_timer = 0;
    if (self->app_registered) {
        self->app_registered = false;
        self->call(self->adapter_path, "org.bluez.GattManager1", "UnregisterApplication",
                   g_variant_new("(o)", kAppPath)); // NOLINT(cppcoreguidelines-pro-type-vararg)
    }
    remove_devices(self->bus, self->adapter_path, true);
    self->set_property(self->adapter_path, "org.bluez.Adapter1", "Powered", g_variant_new_boolean(FALSE));
    return G_SOURCE_REMOVE;
}

} // namespace

Bluez::Bluez(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}

Result<std::unique_ptr<Bluez>> Bluez::create(GDBusConnection* bus, std::string device_id, const std::string& adapter,
                                             BluezEvents& events) {
    auto path = find_adapter(bus, adapter);
    if (!path) {
        return fail(path.error());
    }
    remove_devices(bus, *path, false);
    auto impl = std::make_unique<Impl>();
    impl->bus = bus;
    impl->device_id = std::move(device_id);
    impl->adapter_path = std::move(*path);
    impl->events = &events;
    GError* raw = nullptr;
    impl->node.reset(g_dbus_node_info_new_for_xml(kXml, &raw));
    if (!impl->node) {
        const ErrorPtr err(raw);
        return fail(ErrorKind::Io, "introspection data: " + message(err.get()));
    }
    const auto export_object = [&impl, bus](const char* p, const char* iface) -> keymaker::Status {
        GError* e = nullptr;
        const guint id =
            g_dbus_connection_register_object(bus, p, impl->iface(iface), &kVTable, impl.get(), nullptr, &e);
        if (id == 0) {
            const ErrorPtr err(e);
            return fail(ErrorKind::Io, std::string("export ") + p + ": " + message(err.get()));
        }
        impl->registrations.push_back(id);
        return {};
    };
    for (const auto& [p, i] : std::array<std::pair<const char*, const char*>, 7>{{
             {kAppPath, "org.freedesktop.DBus.ObjectManager"},
             {kServicePath, "org.bluez.GattService1"},
             {kRxPath, "org.bluez.GattCharacteristic1"},
             {kTxPath, "org.bluez.GattCharacteristic1"},
             {kInfoPath, "org.bluez.GattCharacteristic1"},
             {kAdvPath, "org.bluez.LEAdvertisement1"},
             {kAgentPath, "org.bluez.Agent1"},
         }}) {
        if (auto ok = export_object(p, i); !ok) {
            return fail(ok.error());
        }
    }
    impl->signal_sub = g_dbus_connection_signal_subscribe(bus, kBluez, "org.freedesktop.DBus.Properties",
                                                          "PropertiesChanged", nullptr, "org.bluez.Device1",
                                                          G_DBUS_SIGNAL_FLAGS_NONE, on_signal, impl.get(), nullptr);
    impl->added_sub =
        g_dbus_connection_signal_subscribe(bus, kBluez, "org.freedesktop.DBus.ObjectManager", "InterfacesAdded", "/",
                                           nullptr, G_DBUS_SIGNAL_FLAGS_NONE, on_added_signal, impl.get(), nullptr);
    // Just Works with NoInputNoOutput, as the default agent (PROTOCOL §2.5).
    impl->call("/org/bluez", "org.bluez.AgentManager1", "RegisterAgent",
               g_variant_new("(os)", kAgentPath, "NoInputNoOutput"), // NOLINT(cppcoreguidelines-pro-type-vararg)
               [](Impl* self, bool ok) {
                   if (ok) {
                       self->call("/org/bluez", "org.bluez.AgentManager1", "RequestDefaultAgent",
                                  g_variant_new("(o)", kAgentPath)); // NOLINT(cppcoreguidelines-pro-type-vararg)
                   }
               });
    return std::unique_ptr<Bluez>(new Bluez(std::move(impl))); // private constructor
}

Bluez::~Bluez() {
    if (!impl_) {
        return;
    }
    if (impl_->signal_sub != 0) {
        g_dbus_connection_signal_unsubscribe(impl_->bus, impl_->signal_sub);
    }
    if (impl_->added_sub != 0) {
        g_dbus_connection_signal_unsubscribe(impl_->bus, impl_->added_sub);
    }
    if (impl_->power_off_timer != 0) {
        g_source_remove(impl_->power_off_timer);
    }
    for (const guint id : impl_->registrations) {
        g_dbus_connection_unregister_object(impl_->bus, id);
    }
}

void Bluez::set_powered(bool on) {
    impl_->want_powered = on;
    if (impl_->power_off_timer != 0) { // a reset during the delay: stay on
        g_source_remove(impl_->power_off_timer);
        impl_->power_off_timer = 0;
    }
    if (on) {
        // Power on, bondable without a timeout, then register the GATT app.
        // Bondable because a configurator's BlueZ asks to bond and Linux
        // refuses that pairing outright on a non-bondable peripheral (Stage 3
        // hardware test). No bond is kept: the agent lets only the current
        // session's configurator pair, and its device and keys are removed
        // when it disconnects (PROTOCOL §2.5, GATEWAY.md §4.2).
        impl_->set_property(impl_->adapter_path, "org.bluez.Adapter1", "Powered", g_variant_new_boolean(TRUE),
                            [](Impl* self, bool /*ok*/) {
                                self->set_property(self->adapter_path, "org.bluez.Adapter1", "PairableTimeout",
                                                   g_variant_new_uint32(0));
                                self->set_property(self->adapter_path, "org.bluez.Adapter1", "Pairable",
                                                   g_variant_new_boolean(TRUE));
                                // Already registered (a reset while unprovisioned, or
                                // within the power-off delay): registering again fails
                                // with AlreadyExists, and treating that as "not
                                // registered" stopped advertising for good.
                                if (self->app_registered) {
                                    self->register_advertisement();
                                    return;
                                }
                                self->call(self->adapter_path, "org.bluez.GattManager1", "RegisterApplication",
                                           g_variant_new("(o@a{sv})", kAppPath, // NOLINT
                                                         g_variant_new_array(G_VARIANT_TYPE("{sv}"), nullptr, 0)),
                                           [](Impl* s, bool ok) {
                                               s->app_registered = ok;
                                               s->register_advertisement();
                                           });
                            });
        return;
    }
    // Stop advertising now; unregister the GATT application, remove every
    // device and power off after kPowerOffDelayMs (see there).
    impl_->want_adv = false;
    impl_->unregister_advertisement();
    impl_->power_off_timer = g_timeout_add(kPowerOffDelayMs, power_off_after_delay, impl_.get());
}

void Bluez::set_advertising(bool on) {
    impl_->want_adv = on;
    if (on) {
        impl_->register_advertisement();
    } else {
        impl_->unregister_advertisement();
    }
}

void Bluez::notify(ByteView chunk) {
    GVariantBuilder changed;
    g_variant_builder_init(&changed, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&changed, "{sv}", "Value", bytes_variant(chunk)); // NOLINT(cppcoreguidelines-pro-type-vararg)
    GError* raw = nullptr;
    if (g_dbus_connection_emit_signal(impl_->bus, nullptr, kTxPath, "org.freedesktop.DBus.Properties",
                                      "PropertiesChanged",
                                      g_variant_new("(sa{sv}as)", "org.bluez.GattCharacteristic1", &changed, // NOLINT
                                                    nullptr),
                                      &raw) == FALSE) {
        const ErrorPtr err(raw);
        log("bluez_error", "notify: " + message(err.get()));
    }
}

void Bluez::disconnect(const std::string& device) {
    impl_->call(device, "org.bluez.Device1", "Disconnect", nullptr);
}

} // namespace keymaker::gateway::glib
