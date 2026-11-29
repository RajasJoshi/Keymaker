#include "bluez_radio.hpp"

#include "keymaker/constants.hpp"

#include <chrono>
#include <deque>
#include <gio/gio.h>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace keymaker::cli {

namespace {

constexpr const char* kBluez = "org.bluez";
constexpr const char* kAgentPath = "/com/example/keymaker/configurator_agent";
using namespace std::chrono_literals;

template <auto Free> struct GDeleter {
    template <class T> void operator()(T* p) const noexcept { Free(p); }
};
using VariantPtr = std::unique_ptr<GVariant, GDeleter<g_variant_unref>>;
using ErrorPtr = std::unique_ptr<GError, GDeleter<g_error_free>>;
using NodePtr = std::unique_ptr<GDBusNodeInfo, GDeleter<g_dbus_node_info_unref>>;
using CharPtr = std::unique_ptr<gchar, GDeleter<g_free>>;

std::string message(const GError* e) {
    return e != nullptr && e->message != nullptr ? e->message : "unknown error";
}

bool remote_error_is(const GError* e, std::string_view name) {
    const CharPtr remote(e != nullptr ? g_dbus_error_get_remote_error(e) : nullptr);
    return remote && std::string_view(remote.get()) == name;
}

Bytes variant_bytes(GVariant* v) {
    gsize n = 0;
    const void* data = g_variant_get_fixed_array(v, &n, 1);
    if (data == nullptr || n == 0) {
        return {};
    }
    // C-interop: g_variant_get_fixed_array returned exactly n one-byte elements.
#pragma clang unsafe_buffer_usage begin
    const std::span<const std::uint8_t> view(static_cast<const std::uint8_t*>(data), n);
#pragma clang unsafe_buffer_usage end
    return {view.begin(), view.end()};
}

GVariant* bytes_variant(ByteView b) {
    return g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, b.data(), b.size(), 1);
}

/// A private GMainContext, the thread default for the radio's lifetime: our
/// pairing agent and signal handlers run only while we iterate it, so no
/// callback ever arrives on another thread.
class Loop {
  public:
    Loop() : ctx_(g_main_context_new()) { g_main_context_push_thread_default(ctx_); }
    Loop(const Loop&) = delete;
    Loop& operator=(const Loop&) = delete;
    Loop(Loop&&) = delete;
    Loop& operator=(Loop&&) = delete;
    ~Loop() {
        g_main_context_pop_thread_default(ctx_);
        g_main_context_unref(ctx_);
    }

    /// Iterate until `done()` or `timeout`; returns done().
    template <class F> bool run_until(const F& done, std::chrono::milliseconds timeout) {
        bool timed_out = false;
        GSource* t = g_timeout_source_new(static_cast<guint>(timeout.count()));
        g_source_set_callback(
            t,
            [](gpointer p) -> gboolean {
                *static_cast<bool*>(p) = true;
                return G_SOURCE_REMOVE;
            },
            &timed_out, nullptr);
        g_source_attach(t, ctx_);
        while (!done() && !timed_out) {
            (void)g_main_context_iteration(ctx_, TRUE);
        }
        g_source_destroy(t);
        g_source_unref(t);
        return done();
    }
    void sleep(std::chrono::milliseconds d) {
        (void)run_until([] { return false; }, d);
    }

  private:
    GMainContext* ctx_;
};

/// An asynchronous call answered while the loop runs: bluetoothd calls back
/// into our agent during Connect / Pair, which a synchronous call would block.
struct Pending {
    bool done = false;
    VariantPtr reply;
    ErrorPtr error;
};

struct Reply {
    VariantPtr value;
    ErrorPtr error;
};

Reply call(GDBusConnection* bus, Loop& loop, const std::string& path, const char* iface, const char* method,
           GVariant* params, std::chrono::milliseconds timeout) {
    auto state = std::make_shared<Pending>();
    g_dbus_connection_call(
        bus, kBluez, path.c_str(), iface, method, params, nullptr, G_DBUS_CALL_FLAGS_NONE,
        static_cast<gint>(timeout.count()), nullptr,
        [](GObject* src, GAsyncResult* res, gpointer data) {
            const std::unique_ptr<std::shared_ptr<Pending>> holder(static_cast<std::shared_ptr<Pending>*>(data));
            GError* raw = nullptr;
            (*holder)->reply.reset(g_dbus_connection_call_finish(G_DBUS_CONNECTION(src), res, &raw));
            (*holder)->error.reset(raw);
            (*holder)->done = true;
        },
        new std::shared_ptr<Pending>(state)); // NOLINT(cppcoreguidelines-owning-memory): freed by the callback
    // GDBus answers with a timeout error itself; the margin only guards against a lost reply.
    (void)loop.run_until([&state] { return state->done; }, timeout + 2s);
    Reply r;
    if (!state->done) {
        r.error.reset(g_error_new_literal(G_IO_ERROR, G_IO_ERROR_TIMED_OUT, "no answer from bluetoothd"));
        return r;
    }
    r.value = std::move(state->reply);
    r.error = std::move(state->error);
    return r;
}

/// The managed objects of org.bluez: (path, a{sa{sv}}).
std::vector<std::pair<std::string, VariantPtr>> managed_objects(GDBusConnection* bus, Loop& loop) {
    std::vector<std::pair<std::string, VariantPtr>> out;
    const Reply r = call(bus, loop, "/", "org.freedesktop.DBus.ObjectManager", "GetManagedObjects", nullptr, 10s);
    if (!r.value) {
        return out;
    }
    GVariantIter* it = nullptr;
    g_variant_get(r.value.get(), "(a{oa{sa{sv}}})", &it); // NOLINT(cppcoreguidelines-pro-type-vararg)
    const gchar* path = nullptr;
    GVariant* ifaces = nullptr;
    while (g_variant_iter_next(it, "{&o@a{sa{sv}}}", &path, &ifaces) == TRUE) { // NOLINT
        out.emplace_back(path, VariantPtr(ifaces));
    }
    g_variant_iter_free(it);
    return out;
}

VariantPtr iface_props(GVariant* ifaces, const char* iface) {
    return VariantPtr(g_variant_lookup_value(ifaces, iface, nullptr));
}

std::optional<std::string> string_prop(GVariant* props, const char* name) {
    const gchar* s = nullptr;
    if (props != nullptr && g_variant_lookup(props, name, "&s", &s) == TRUE && s != nullptr) { // NOLINT
        return std::string(s);
    }
    return std::nullopt;
}

constexpr const char* kAgentXml = R"XML(
<node>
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

class BluezConnection final : public Connection {
  public:
    BluezConnection(GDBusConnection* bus, Loop& loop, std::string adapter_path, std::string device_path)
        : bus_(bus), loop_(loop), adapter_path_(std::move(adapter_path)), device_path_(std::move(device_path)) {}
    BluezConnection(const BluezConnection&) = delete;
    BluezConnection& operator=(const BluezConnection&) = delete;
    BluezConnection(BluezConnection&&) = delete;
    BluezConnection& operator=(BluezConnection&&) = delete;

    ~BluezConnection() override {
        if (notifying_) {
            (void)call(bus_, loop_, tx_path_, "org.bluez.GattCharacteristic1", "StopNotify", nullptr, 2s);
        }
        (void)call(bus_, loop_, device_path_, "org.bluez.Device1", "Disconnect", nullptr, 5s);
        // No bond is kept (PROTOCOL §2.5): forget the gateway and its keys.
        (void)call(bus_, loop_, adapter_path_, "org.bluez.Adapter1", "RemoveDevice",
                   g_variant_new("(o)", device_path_.c_str()), 5s); // NOLINT(cppcoreguidelines-pro-type-vararg)
        if (agent_registered_) {
            (void)call(bus_, loop_, "/org/bluez", "org.bluez.AgentManager1", "UnregisterAgent",
                       g_variant_new("(o)", kAgentPath), 2s); // NOLINT(cppcoreguidelines-pro-type-vararg)
        }
        for (const guint id : subscriptions_) {
            g_dbus_connection_signal_unsubscribe(bus_, id);
        }
        if (agent_object_ != 0) {
            g_dbus_connection_unregister_object(bus_, agent_object_);
        }
    }

    keymaker::Status open() {
        subscriptions_.push_back(g_dbus_connection_signal_subscribe(
            bus_, kBluez, "org.freedesktop.DBus.Properties", "PropertiesChanged", device_path_.c_str(),
            "org.bluez.Device1", G_DBUS_SIGNAL_FLAGS_NONE, on_device_changed, this, nullptr));
        if (auto a = register_agent(); !a) {
            return a;
        }
        const Reply c = call(bus_, loop_, device_path_, "org.bluez.Device1", "Connect", nullptr, 30s);
        if (c.error) {
            return fail(ErrorKind::Io, "connect: " + message(c.error.get()));
        }
        connected_ = true;
        if (!loop_.run_until([this] { return services_resolved() || !connected_; }, 20s) || !connected_) {
            return fail(ErrorKind::Io, "the gateway's services did not appear");
        }
        // Explicit pairing, Just Works (PROTOCOL §2.5); our agent answers for this device only.
        const Reply p = call(bus_, loop_, device_path_, "org.bluez.Device1", "Pair", nullptr, 40s);
        if (p.error && !remote_error_is(p.error.get(), "org.bluez.Error.AlreadyExists")) {
            return fail(ErrorKind::Io, "pairing failed: " + message(p.error.get()));
        }
        if (auto f = find_characteristics(); !f) {
            return f;
        }
        subscriptions_.push_back(g_dbus_connection_signal_subscribe(
            bus_, kBluez, "org.freedesktop.DBus.Properties", "PropertiesChanged", tx_path_.c_str(),
            "org.bluez.GattCharacteristic1", G_DBUS_SIGNAL_FLAGS_NONE, on_tx_changed, this, nullptr));
        const Reply n = call(bus_, loop_, tx_path_, "org.bluez.GattCharacteristic1", "StartNotify", nullptr, 10s);
        if (n.error) {
            return fail(ErrorKind::Io, "subscribe: " + message(n.error.get()));
        }
        notifying_ = true;
        return {};
    }

    [[nodiscard]] std::size_t mtu() const noexcept override { return mtu_; }

    keymaker::Status write(ByteView chunk) override {
        GVariantBuilder opts;
        g_variant_builder_init(&opts, G_VARIANT_TYPE("a{sv}"));
        g_variant_builder_add(&opts, "{sv}", "type", g_variant_new_string("request")); // NOLINT
        const Reply r = call(bus_, loop_, rx_path_, "org.bluez.GattCharacteristic1", "WriteValue",
                             g_variant_new("(@aya{sv})", bytes_variant(chunk), &opts), 10s); // NOLINT
        if (r.error) {
            return fail(ErrorKind::Io, "write: " + message(r.error.get()));
        }
        return {};
    }

    Result<std::optional<Bytes>> next_notification(std::chrono::milliseconds timeout) override {
        (void)loop_.run_until([this] { return !queue_.empty() || !connected_; }, timeout);
        if (queue_.empty()) {
            return std::optional<Bytes>{};
        }
        Bytes b = std::move(queue_.front());
        queue_.pop_front();
        return std::optional<Bytes>(std::move(b));
    }

    Result<std::optional<Bytes>> read_info() override {
        if (info_path_.empty()) {
            return std::optional<Bytes>{};
        }
        GVariantBuilder opts;
        g_variant_builder_init(&opts, G_VARIANT_TYPE("a{sv}"));
        const Reply r = call(bus_, loop_, info_path_, "org.bluez.GattCharacteristic1", "ReadValue",
                             g_variant_new("(a{sv})", &opts), 10s); // NOLINT(cppcoreguidelines-pro-type-vararg)
        if (r.error) {
            return fail(ErrorKind::Io, "INFO: " + message(r.error.get()));
        }
        const VariantPtr v(g_variant_get_child_value(r.value.get(), 0));
        return std::optional<Bytes>(variant_bytes(v.get()));
    }

  private:
    keymaker::Status register_agent() {
        GError* raw = nullptr;
        node_.reset(g_dbus_node_info_new_for_xml(kAgentXml, &raw));
        const ErrorPtr err(raw);
        if (!node_) {
            return fail(ErrorKind::Io, "agent: " + message(err.get()));
        }
        static const GDBusInterfaceVTable vtable = {
            .method_call = on_agent_call, .get_property = nullptr, .set_property = nullptr, .padding = {}};
        GError* reg_raw = nullptr;
        agent_object_ = g_dbus_connection_register_object(bus_, kAgentPath, node_->interfaces[0], // NOLINT
                                                          &vtable, this, nullptr, &reg_raw);
        const ErrorPtr reg_err(reg_raw);
        if (agent_object_ == 0) {
            return fail(ErrorKind::Io, "agent: " + message(reg_err.get()));
        }
        const Reply r = call(bus_, loop_, "/org/bluez", "org.bluez.AgentManager1", "RegisterAgent",
                             g_variant_new("(os)", kAgentPath, "NoInputNoOutput"), 5s); // NOLINT
        if (r.error) {
            return fail(ErrorKind::Io, "agent: " + message(r.error.get()));
        }
        agent_registered_ = true;
        // The default agent while this connection is open: a desktop agent
        // would otherwise ask the technician to confirm (Stage 3 hardware test).
        (void)call(bus_, loop_, "/org/bluez", "org.bluez.AgentManager1", "RequestDefaultAgent",
                   g_variant_new("(o)", kAgentPath), 5s); // NOLINT(cppcoreguidelines-pro-type-vararg)
        return {};
    }

    [[nodiscard]] bool services_resolved() const {
        const Reply r = call(bus_, loop_, device_path_, "org.freedesktop.DBus.Properties", "Get",
                             g_variant_new("(ss)", "org.bluez.Device1", "ServicesResolved"), 5s); // NOLINT
        if (!r.value) {
            return false;
        }
        VariantPtr inner;
        GVariant* v = nullptr;
        g_variant_get(r.value.get(), "(v)", &v); // NOLINT(cppcoreguidelines-pro-type-vararg)
        inner.reset(v);
        return g_variant_get_boolean(inner.get()) == TRUE;
    }

    keymaker::Status find_characteristics() {
        const std::string prefix = device_path_ + "/";
        for (const auto& [path, ifaces] : managed_objects(bus_, loop_)) {
            if (!std::string_view(path).starts_with(prefix)) {
                continue;
            }
            const VariantPtr props = iface_props(ifaces.get(), "org.bluez.GattCharacteristic1");
            const auto uuid = string_prop(props.get(), "UUID");
            if (!uuid) {
                continue;
            }
            if (*uuid == uuids::kRx) {
                rx_path_ = path;
                guint16 mtu = 0;
                if (g_variant_lookup(props.get(), "MTU", "q", &mtu) == TRUE && mtu >= 23) { // NOLINT
                    mtu_ = mtu;
                }
            } else if (*uuid == uuids::kTx) {
                tx_path_ = path;
            } else if (*uuid == uuids::kInfo) {
                info_path_ = path;
            }
        }
        if (rx_path_.empty() || tx_path_.empty()) {
            return fail(ErrorKind::Io, "the gateway does not offer the Keymaker service");
        }
        return {};
    }

    static void on_tx_changed(GDBusConnection* /*c*/, const gchar* /*sender*/, const gchar* /*path*/,
                              const gchar* /*iface*/, const gchar* /*signal*/, GVariant* params, gpointer data) {
        auto* self = static_cast<BluezConnection*>(data);
        GVariant* changed = nullptr;
        g_variant_get_child(params, 1, "@a{sv}", &changed); // NOLINT(cppcoreguidelines-pro-type-vararg)
        const VariantPtr c(changed);
        const VariantPtr value(g_variant_lookup_value(c.get(), "Value", G_VARIANT_TYPE("ay")));
        if (value) {
            self->queue_.push_back(variant_bytes(value.get()));
        }
    }

    static void on_device_changed(GDBusConnection* /*c*/, const gchar* /*sender*/, const gchar* /*path*/,
                                  const gchar* /*iface*/, const gchar* /*signal*/, GVariant* params, gpointer data) {
        auto* self = static_cast<BluezConnection*>(data);
        GVariant* changed = nullptr;
        g_variant_get_child(params, 1, "@a{sv}", &changed); // NOLINT(cppcoreguidelines-pro-type-vararg)
        const VariantPtr c(changed);
        gboolean connected = TRUE;
        if (g_variant_lookup(c.get(), "Connected", "b", &connected) == TRUE && connected == FALSE) { // NOLINT
            self->connected_ = false;
        }
    }

    /// Just Works for the gateway being provisioned only; everything else,
    /// and every PIN or passkey request, is refused (PROTOCOL §2.5).
    static void on_agent_call(GDBusConnection* /*c*/, const gchar* /*sender*/, const gchar* /*path*/,
                              const gchar* /*iface*/, const gchar* method, GVariant* params, GDBusMethodInvocation* inv,
                              gpointer data) {
        const auto* self = static_cast<const BluezConnection*>(data);
        const std::string_view m(method);
        if (m == "Release" || m == "Cancel") {
            g_dbus_method_invocation_return_value(inv, nullptr);
            return;
        }
        if (m == "RequestConfirmation" || m == "RequestAuthorization") {
            const gchar* device = nullptr;
            g_variant_get_child(params, 0, "&o", &device); // NOLINT(cppcoreguidelines-pro-type-vararg)
            if (device != nullptr && self->device_path_ == device) {
                g_dbus_method_invocation_return_value(inv, nullptr);
                return;
            }
        }
        g_dbus_method_invocation_return_dbus_error(inv, "org.bluez.Error.Rejected", "not the gateway being set up");
    }

    GDBusConnection* bus_;
    Loop& loop_;
    std::string adapter_path_;
    std::string device_path_;
    std::string rx_path_;
    std::string tx_path_;
    std::string info_path_;
    std::size_t mtu_ = 23;
    std::deque<Bytes> queue_;
    bool connected_ = false;
    bool notifying_ = false;
    bool agent_registered_ = false;
    NodePtr node_;
    guint agent_object_ = 0;
    std::vector<guint> subscriptions_;
};

class BluezRadio final : public Radio {
  public:
    BluezRadio(GDBusConnection* bus, std::string adapter_path) : bus_(bus), adapter_path_(std::move(adapter_path)) {}
    BluezRadio(const BluezRadio&) = delete;
    BluezRadio& operator=(const BluezRadio&) = delete;
    BluezRadio(BluezRadio&&) = delete;
    BluezRadio& operator=(BluezRadio&&) = delete;
    ~BluezRadio() override { g_object_unref(bus_); }

    /// Pick the adapter (the first, or the one named) and power it on if needed.
    keymaker::Status select_adapter(const std::string& adapter) {
        for (const auto& [path, ifaces] : managed_objects(bus_, loop_)) {
            const VariantPtr props = iface_props(ifaces.get(), "org.bluez.Adapter1");
            if (!props || (!adapter.empty() && !std::string_view(path).ends_with("/" + adapter))) {
                continue;
            }
            adapter_path_ = path;
            gboolean powered = FALSE;
            (void)g_variant_lookup(props.get(), "Powered", "b", &powered); // NOLINT(cppcoreguidelines-pro-type-vararg)
            if (powered == FALSE) {
                const Reply on = call(bus_, loop_, path, "org.freedesktop.DBus.Properties", "Set",
                                      g_variant_new("(ssv)", "org.bluez.Adapter1", "Powered", // NOLINT
                                                    g_variant_new_boolean(TRUE)),
                                      5s);
                if (on.error) {
                    return fail(ErrorKind::Io,
                                "Bluetooth is off and could not be turned on: " + message(on.error.get()));
                }
            }
            return {};
        }
        return fail(ErrorKind::Io,
                    adapter.empty() ? "no Bluetooth adapter" : "Bluetooth adapter " + adapter + " not found");
    }

    Result<std::optional<int>> find(std::string_view device_id, std::chrono::milliseconds timeout) override {
        const std::string name = std::string(kNamePrefix) + std::string(device_id);
        GVariantBuilder filter;
        g_variant_builder_init(&filter, G_VARIANT_TYPE("a{sv}"));
        g_variant_builder_add(&filter, "{sv}", "Transport", g_variant_new_string("le")); // NOLINT
        const gchar* service[] = {uuids::kService.data()};                               // NOLINT
        g_variant_builder_add(&filter, "{sv}", "UUIDs", g_variant_new_strv(service, 1)); // NOLINT
        (void)call(bus_, loop_, adapter_path_, "org.bluez.Adapter1", "SetDiscoveryFilter",
                   g_variant_new("(a{sv})", &filter), 5s); // NOLINT(cppcoreguidelines-pro-type-vararg)
        const Reply start = call(bus_, loop_, adapter_path_, "org.bluez.Adapter1", "StartDiscovery", nullptr, 5s);
        if (start.error && !remote_error_is(start.error.get(), "org.bluez.Error.InProgress")) {
            return fail(ErrorKind::Io, "cannot scan: " + message(start.error.get()));
        }
        std::optional<int> rssi;
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        while (!rssi && std::chrono::steady_clock::now() < deadline) {
            rssi = seen(name);
            if (!rssi) {
                loop_.sleep(250ms);
            }
        }
        (void)call(bus_, loop_, adapter_path_, "org.bluez.Adapter1", "StopDiscovery", nullptr, 5s);
        return rssi;
    }

    Result<std::unique_ptr<Connection>> connect(std::string_view device_id) override {
        const std::string name = std::string(kNamePrefix) + std::string(device_id);
        auto path = device_path(name, false);
        if (!path) {
            if (auto f = find(device_id, 10s); !f || !f->has_value()) {
                return fail(ErrorKind::Io, name + " not found");
            }
            path = device_path(name, false);
        }
        if (!path) {
            return fail(ErrorKind::Io, name + " not found");
        }
        auto conn = std::make_unique<BluezConnection>(bus_, loop_, adapter_path_, *path);
        if (auto o = conn->open(); !o) {
            return fail(o.error());
        }
        return std::unique_ptr<Connection>(std::move(conn));
    }

  private:
    /// RSSI of `name` seen during the current discovery (a cached, silent device has none).
    std::optional<int> seen(const std::string& name) {
        for (const auto& [path, ifaces] : managed_objects(bus_, loop_)) {
            if (!std::string_view(path).starts_with(adapter_path_ + "/")) {
                continue;
            }
            const VariantPtr props = iface_props(ifaces.get(), "org.bluez.Device1");
            gint16 rssi = 0;
            // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg): GVariant's C API
            const bool has_rssi = g_variant_lookup(props.get(), "RSSI", "n", &rssi) == TRUE;
            if (string_prop(props.get(), "Name") == name && has_rssi) {
                return static_cast<int>(rssi);
            }
        }
        return std::nullopt;
    }

    std::optional<std::string> device_path(const std::string& name, bool need_rssi) {
        for (const auto& [path, ifaces] : managed_objects(bus_, loop_)) {
            if (!std::string_view(path).starts_with(adapter_path_ + "/")) {
                continue;
            }
            const VariantPtr props = iface_props(ifaces.get(), "org.bluez.Device1");
            gint16 rssi = 0;
            if (string_prop(props.get(), "Name") == name &&
                (!need_rssi || g_variant_lookup(props.get(), "RSSI", "n", &rssi) == TRUE)) { // NOLINT
                return path;
            }
        }
        return std::nullopt;
    }

    Loop loop_; // first: the thread default before anything subscribes or registers
    GDBusConnection* bus_;
    std::string adapter_path_;
};

} // namespace

Result<std::unique_ptr<Radio>> make_bluez_radio(const std::string& adapter) {
    GError* raw = nullptr;
    const CharPtr address(g_dbus_address_get_for_bus_sync(G_BUS_TYPE_SYSTEM, nullptr, &raw));
    if (!address) {
        const ErrorPtr err(raw);
        return fail(ErrorKind::Io, "system bus: " + message(err.get()));
    }
    // A private connection: its signals and our agent's calls are dispatched
    // only in the radio's own context, never in someone else's main loop.
    // GDBusConnectionFlags is a bit set: OR-ed values are valid though no enumerator names them.
    // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange)
    const auto flags = static_cast<GDBusConnectionFlags>(G_DBUS_CONNECTION_FLAGS_AUTHENTICATION_CLIENT |
                                                         G_DBUS_CONNECTION_FLAGS_MESSAGE_BUS_CONNECTION);
    GDBusConnection* bus = g_dbus_connection_new_for_address_sync(address.get(), flags, nullptr, nullptr, &raw);
    if (bus == nullptr) {
        const ErrorPtr err(raw);
        return fail(ErrorKind::Io, "system bus: " + message(err.get()));
    }
    auto radio = std::make_unique<BluezRadio>(bus, std::string()); // owns `bus` from here
    if (auto a = radio->select_adapter(adapter); !a) {
        return fail(a.error());
    }
    return std::unique_ptr<Radio>(std::move(radio));
}

} // namespace keymaker::cli
