// The gateway agent's files (docs/GATEWAY.md §7): atomic writes, the attempt
// counter, the lifecycle state and the factory identity.

#include "helpers.hpp"
#include "keymaker/gateway/files.hpp"

#include <cstdlib>
#include <filesystem>
#include <gtest/gtest.h>
#include <sys/stat.h>
#include <unistd.h>

using namespace keymaker;
using namespace keymaker::test;
using namespace keymaker::gateway;
namespace fs = std::filesystem;

namespace {

/// A fresh private directory, removed afterwards.
struct TempDir {
    fs::path path;
    TempDir() {
        std::string tmpl = (fs::temp_directory_path() / "keymaker-test-XXXXXX").string();
        path = ::mkdtemp(tmpl.data());
    }
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;
    TempDir(TempDir&&) = delete;
    TempDir& operator=(TempDir&&) = delete;
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};

unsigned mode_of(const fs::path& p) {
    struct stat st{};
    EXPECT_EQ(::stat(p.c_str(), &st), 0);
    return st.st_mode & 0777U;
}

void put(const fs::path& p, std::string_view text, unsigned mode = 0600) {
    ASSERT_TRUE(atomic_write(p, as_bytes(text), mode).has_value());
}

/// Install the demo identity the way the factory (Stage 4) will.
void install_identity(const fs::path& dir, unsigned key_mode = 0600) {
    fs::create_directories(dir);
    const auto& rec = record_for("3F9A2C");
    put(dir / "device-id", "3F9A2C\n", 0600);
    put(dir / "device.crt", test::read_file("tests/vectors/vector-device.crt"), 0600);
    put(dir / "device.key", test::read_file("tests/vectors/vector-device.key"), key_mode);
    put(dir / "verifier.json", R"({"v":1,"w0":")" + to_hex(rec.w0.view()) + R"(","L":")" + to_hex(rec.L) + R"("})");
}

} // namespace

TEST(GatewayFiles, AtomicWriteReplacesTheFileWithExactModeAndNoLeftovers) {
    TempDir d;
    const fs::path p = d.path / "state.json";
    put(p, "first", 0600);
    put(p, "second", 0640);
    EXPECT_EQ(as_chars(gateway::read_file(p).value().value()), "second");
    EXPECT_EQ(mode_of(p), 0640U);
    EXPECT_FALSE(fs::exists(d.path / "state.json.tmp"));
    EXPECT_FALSE(gateway::read_file(d.path / "absent").value().has_value()) << "missing is not an error";
}

TEST(GatewayFiles, AttemptCounterRoundTripsAndFailsClosedWhenDamaged) {
    TempDir d;
    FileAttemptStore store(d.path / "attempts.json");
    EXPECT_EQ(store.load().value(), device::AttemptState{}) << "a missing file is a factory-new counter";
    const device::AttemptState s{.failures = 6, .locked_until = 1'800'000'060, .last_seen = 1'800'000'000};
    ASSERT_TRUE(store.save(s).has_value());
    EXPECT_EQ(store.load().value(), s);
    EXPECT_EQ(mode_of(d.path / "attempts.json"), 0600U);

    for (const char* damaged : {"", "not json", R"({"v":2,"failures":0,"locked_until":0,"last_seen":0})",
                                R"({"v":1,"failures":-1,"locked_until":0,"last_seen":0})",
                                R"({"v":1,"failures":4294967296,"locked_until":0,"last_seen":0})",
                                R"({"v":1,"locked_until":0,"last_seen":0})"}) {
        put(d.path / "attempts.json", damaged);
        EXPECT_FALSE(store.load().has_value()) << "must not read as zero failures: " << damaged;
    }
}

TEST(GatewayFiles, LifecycleStateRoundTripsIncludingTheLastResult) {
    TempDir d;
    FileStateStore store(d.path / "state.json");
    EXPECT_EQ(store.load().value(), PersistentState{});
    ResultBody body;
    body.ok = true;
    body.device_id = "3F9A2C";
    body.ssid = std::string(kSsid);
    body.ip = "192.168.50.23";
    body.gateway = "192.168.50.1";
    body.gateway_reachable = true;
    body.boot_id = "b";
    body.uptime_s = 42;
    const PersistentState s{.state = LifecycleState::Unprovisioned,
                            .connection_uuid = "uuid-1",
                            .country = "GB",
                            .last_result = body,
                            .pending_uuid = "uuid-2"};
    ASSERT_TRUE(store.save(s).has_value());
    EXPECT_EQ(store.load().value(), s);
    const auto text = gateway::read_file(d.path / "state.json").value().value();
    EXPECT_FALSE(contains(text, kPsk)) << "no secrets in the state file";

    put(d.path / "state.json", R"({"v":1,"state":"bogus"})");
    EXPECT_FALSE(store.load().has_value());
}

TEST(GatewayFiles, IdentityLoadsAndMatchesTheFactoryRecord) {
    TempDir d;
    install_identity(d.path / "identity");
    const auto id = load_identity(d.path / "identity");
    ASSERT_TRUE(id.has_value()) << id.error().message();
    EXPECT_EQ((*id)->device_id, "3F9A2C");
    EXPECT_EQ((*id)->verifier.L, record_for("3F9A2C").L);
}

TEST(GatewayFiles, IdentityKeyReadableByOthersIsRefused) {
    TempDir d;
    install_identity(d.path / "identity", 0644);
    const auto id = load_identity(d.path / "identity");
    ASSERT_FALSE(id.has_value());
    EXPECT_NE(id.error().message().find("device.key"), std::string::npos);
}

TEST(GatewayFiles, MissingOrInvalidIdentityIsReportedByFileName) {
    TempDir d;
    auto r = load_identity(d.path / "identity");
    ASSERT_FALSE(r.has_value());
    EXPECT_NE(r.error().message().find("device-id"), std::string::npos);

    install_identity(d.path / "identity");
    put(d.path / "identity" / "verifier.json", R"({"v":1,"w0":"00","L":"00"})");
    r = load_identity(d.path / "identity");
    ASSERT_FALSE(r.has_value());
    EXPECT_NE(r.error().message().find("verifier.json"), std::string::npos);
}

TEST(GatewayFiles, StatusFileHasTheDocumentedShape) {
    const Bytes j = status_json(LifecycleState::Unprovisioned, "3F9A2C", true, true, std::nullopt);
    EXPECT_EQ(as_chars(j), R"({"device_id":"3F9A2C","last_result":null,"session_active":true,)"
                           R"("setup_window_open":true,"state":"unprovisioned","v":1})");
}
