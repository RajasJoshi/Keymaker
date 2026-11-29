// The gateway's status service (ARCHITECTURE §3, GATEWAY.md §8) on a private
// D-Bus session bus: run under `dbus-run-session` (see tests/CMakeLists.txt).
// Checks the properties a gateway application reads and who may call Reset().

#include "glib.hpp"
#include "status.hpp"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <sstream>
#include <unistd.h>

using namespace keymaker;
using namespace keymaker::gateway;
using namespace keymaker::gateway::glib;
namespace fs = std::filesystem;

namespace {

struct Events final : StatusEvents {
    int resets = 0;
    int opens = 0;
    void on_reset_requested() override { ++resets; }
    void on_open_window_requested() override { ++opens; }
};

/// The service handles calls on this thread's main context, so the client
/// must not block it: call asynchronously and iterate until the reply.
struct Reply {
    VariantPtr value;
    ErrorPtr error;
};
Reply call(GDBusConnection* client, const char* iface, const char* method, GVariant* params) {
    Reply r;
    bool done = false;
    struct Ctx {
        Reply* r;
        bool* done;
    } ctx{&r, &done};
    g_dbus_connection_call(
        client, kStatusName, kStatusPath, iface, method, params, nullptr, G_DBUS_CALL_FLAGS_NONE, 5000, nullptr,
        [](GObject* src, GAsyncResult* res, gpointer data) {
            auto* c = static_cast<Ctx*>(data);
            GError* e = nullptr;
            c->r->value.reset(g_dbus_connection_call_finish(G_DBUS_CONNECTION(src), res, &e));
            c->r->error.reset(e);
            *c->done = true;
        },
        &ctx);
    while (!done) {
        g_main_context_iteration(nullptr, TRUE);
    }
    return r;
}

ObjectPtr<GDBusConnection> new_session_connection() {
    const CharPtr addr(g_dbus_address_get_for_bus_sync(G_BUS_TYPE_SESSION, nullptr, nullptr));
    return ObjectPtr<GDBusConnection>(g_dbus_connection_new_for_address_sync(
        addr.get(),
        static_cast<GDBusConnectionFlags>(G_DBUS_CONNECTION_FLAGS_AUTHENTICATION_CLIENT |
                                          G_DBUS_CONNECTION_FLAGS_MESSAGE_BUS_CONNECTION),
        nullptr, nullptr, nullptr));
}

void wait_for_name(GDBusConnection* client) {
    bool appeared = false;
    const guint watch = g_bus_watch_name_on_connection(
        client, kStatusName, G_BUS_NAME_WATCHER_FLAGS_NONE,
        [](GDBusConnection*, const gchar*, const gchar*, gpointer data) { *static_cast<bool*>(data) = true; }, nullptr,
        &appeared, nullptr);
    while (!appeared) {
        g_main_context_iteration(nullptr, TRUE);
    }
    g_bus_unwatch_name(watch);
}

} // namespace

TEST(GatewayDbus, OnlyRootOrTheAdminGroupMayReset) {
    EXPECT_TRUE(may_reset(0));
    if (::getuid() != 0) {
        EXPECT_FALSE(may_reset(::getuid())) << "a test user is not in keymaker-admin";
    }
}

TEST(GatewayDbus, StatusPropertiesStateFileAndResetPermission) {
    ASSERT_NE(std::getenv("DBUS_SESSION_BUS_ADDRESS"), nullptr) << "run under dbus-run-session";
    const ObjectPtr<GDBusConnection> service_bus = new_session_connection();
    const ObjectPtr<GDBusConnection> client = new_session_connection();
    ASSERT_TRUE(service_bus && client);

    std::string tmpl = (fs::temp_directory_path() / "keymaker-dbus-XXXXXX").string();
    const fs::path dir = ::mkdtemp(tmpl.data());
    Events events;
    auto svc = StatusService::create(service_bus.get(), events, dir / "state.json", "test").value();
    svc->publish(StatusSnapshot{.state = LifecycleState::Unprovisioned,
                                .device_id = "3F9A2C",
                                .session_active = true,
                                .setup_window_open = true,
                                .last_result = std::nullopt});
    wait_for_name(client.get());

    // The properties a gateway application reads (ARCHITECTURE §3.2).
    const Reply all =
        call(client.get(), "org.freedesktop.DBus.Properties", "GetAll", g_variant_new("(s)", kStatusInterface));
    ASSERT_TRUE(all.value) << message(all.error.get());
    const VariantPtr props(g_variant_get_child_value(all.value.get(), 0));
    const gchar* state = nullptr;
    const gchar* id = nullptr;
    gboolean active = FALSE;
    EXPECT_TRUE(g_variant_lookup(props.get(), "State", "&s", &state));
    EXPECT_TRUE(g_variant_lookup(props.get(), "DeviceId", "&s", &id));
    EXPECT_TRUE(g_variant_lookup(props.get(), "SessionActive", "b", &active));
    gboolean window = FALSE;
    EXPECT_TRUE(g_variant_lookup(props.get(), "SetupWindowOpen", "b", &window));
    EXPECT_EQ(window, TRUE);
    EXPECT_STREQ(state, "unprovisioned");
    EXPECT_STREQ(id, "3F9A2C");
    EXPECT_EQ(active, TRUE);

    // The state file for scripts: group-readable, no secrets.
    std::ifstream in(dir / "state.json");
    std::stringstream text;
    text << in.rdbuf();
    EXPECT_NE(text.str().find(R"("state":"unprovisioned")"), std::string::npos);
    EXPECT_EQ(fs::status(dir / "state.json").permissions() & fs::perms::all,
              fs::perms::owner_read | fs::perms::owner_write | fs::perms::group_read);

    // Reset(): the agent re-checks the caller, whatever the bus policy allowed.
    const Reply reset = call(client.get(), kStatusInterface, "Reset", nullptr);
    if (::getuid() == 0) {
        EXPECT_TRUE(reset.value) << message(reset.error.get());
        EXPECT_EQ(events.resets, 1);
    } else {
        ASSERT_FALSE(reset.value);
        const CharPtr remote(g_dbus_error_get_remote_error(reset.error.get()));
        EXPECT_STREQ(remote.get(), "org.freedesktop.DBus.Error.AccessDenied");
        EXPECT_EQ(events.resets, 0) << "an unauthorised caller must not reset the gateway";
    }
    // OpenSetupWindow(): privileged in the same way.
    const Reply open = call(client.get(), kStatusInterface, "OpenSetupWindow", nullptr);
    if (::getuid() == 0) {
        EXPECT_TRUE(open.value) << message(open.error.get());
        EXPECT_EQ(events.opens, 1);
    } else {
        ASSERT_FALSE(open.value);
        EXPECT_EQ(events.opens, 0) << "an unauthorised caller must not reopen setup";
    }
    // A second agent cannot take the name: create() fails, so the process
    // exits and systemd retries, instead of running without its status service.
    {
        const ObjectPtr<GDBusConnection> other = new_session_connection();
        Events other_events;
        auto second = StatusService::create(other.get(), other_events, dir / "state2.json", "test");
        ASSERT_FALSE(second.has_value());
        EXPECT_NE(second.error().message().find("owned by another process"), std::string::npos);
    }
    svc.reset();
    fs::remove_all(dir);
}
