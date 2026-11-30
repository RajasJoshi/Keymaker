// The compute agent's files (docs/COMPUTE.md §7): atomic writes, the attempt
// counter, the lifecycle state and the factory identity.

#include "helpers.hpp"
#include "keymaker/compute/files.hpp"

#include <cstdlib>
#include <filesystem>
#include <gtest/gtest.h>
#include <sys/stat.h>
#include <unistd.h>

using namespace keymaker;
using namespace keymaker::test;
using namespace keymaker::compute;
namespace fs = std::filesystem;

namespace {

unsigned mode_of(const fs::path& p) {
    struct stat st{};
    EXPECT_EQ(::stat(p.c_str(), &st), 0);
    return st.st_mode & 0777U;
}

void put(const fs::path& p, std::string_view text, unsigned mode = 0600) {
    ASSERT_TRUE(atomic_write(p, as_bytes(text), mode).has_value());
}

/// Install the demo identity the way the factory does.
void install_identity(const fs::path& dir, unsigned key_mode = 0600) {
    fs::create_directories(dir);
    const auto& rec = record_for("3F9A2C");
    put(dir / "device-id", "3F9A2C\n", 0600);
    put(dir / "device.crt", test::read_file("tests/vectors/vector-device.crt"), 0600);
    put(dir / "device.key", test::read_file("tests/vectors/vector-device.key"), key_mode);
    put(dir / "verifier.json", R"({"v":1,"w0":")" + to_hex(rec.w0.view()) + R"(","L":")" + to_hex(rec.L) + R"("})");
}

} // namespace

TEST(ComputeFiles, AtomicWriteReplacesTheFileWithExactModeAndNoLeftovers) {
    TempDir d;
    const fs::path p = d.path / "state.json";
    put(p, "first", 0600);
    put(p, "second", 0640);
    EXPECT_EQ(as_chars(compute::read_file(p).value().value()), "second");
    EXPECT_EQ(mode_of(p), 0640U);
    EXPECT_FALSE(fs::exists(d.path / "state.json.tmp"));
    EXPECT_FALSE(compute::read_file(d.path / "absent").value().has_value()) << "missing is not an error";
}

TEST(ComputeFiles, AtomicWriteNeverWritesThroughAnExistingTemporaryFile) {
    // Someone who can write to the target's directory may have put NAME.tmp
    // there first. Its inode must never become the result, nor be written to.
    TempDir d;
    const fs::path p = d.path / "request.csr";
    const fs::path tmp = d.path / "request.csr.tmp";
    const fs::path other = d.path / "other";
    put(other, "untouched");

    // A hard link to another file, which also stands for a planted file whose
    // owner keeps it open: same inode, so writes would reach it.
    fs::create_hard_link(other, tmp);
    put(p, "by hard link");
    EXPECT_EQ(as_chars(compute::read_file(p).value().value()), "by hard link");
    EXPECT_EQ(as_chars(compute::read_file(other).value().value()), "untouched");
    EXPECT_FALSE(fs::equivalent(p, other)) << "the result must be a new file";

    // A symbolic link is removed, not followed.
    fs::create_symlink(other, tmp);
    put(p, "by symlink");
    EXPECT_EQ(as_chars(compute::read_file(p).value().value()), "by symlink");
    EXPECT_FALSE(fs::is_symlink(p));
    EXPECT_EQ(as_chars(compute::read_file(other).value().value()), "untouched");

    // Left over from a crash: replaced, so a write never gets stuck.
    put(tmp, "half written");
    put(p, "after a crash");
    EXPECT_EQ(as_chars(compute::read_file(p).value().value()), "after a crash");
    EXPECT_FALSE(fs::exists(tmp));

    // Something that cannot be removed: refused, and the old content stays.
    fs::create_directory(tmp);
    EXPECT_FALSE(atomic_write(p, as_bytes("refused")).has_value());
    EXPECT_EQ(as_chars(compute::read_file(p).value().value()), "after a crash");
}

TEST(ComputeFiles, AttemptCounterRoundTripsAndFailsClosedWhenDamaged) {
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

TEST(ComputeFiles, LifecycleStateRoundTripsIncludingTheLastResult) {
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
    const auto text = compute::read_file(d.path / "state.json").value().value();
    EXPECT_FALSE(contains(text, kPsk)) << "no secrets in the state file";

    put(d.path / "state.json", R"({"v":1,"state":"bogus"})");
    EXPECT_FALSE(store.load().has_value());
}

TEST(ComputeFiles, IdentityLoadsAndMatchesTheFactoryRecord) {
    TempDir d;
    install_identity(d.path / "identity");
    const auto id = load_identity(d.path / "identity");
    ASSERT_TRUE(id.has_value()) << id.error().message();
    EXPECT_EQ((*id)->device_id, "3F9A2C");
    EXPECT_EQ((*id)->verifier.L, record_for("3F9A2C").L);
}

TEST(ComputeFiles, IdentityKeyReadableByOthersIsRefused) {
    TempDir d;
    install_identity(d.path / "identity", 0644);
    const auto id = load_identity(d.path / "identity");
    ASSERT_FALSE(id.has_value());
    EXPECT_NE(id.error().message().find("device.key"), std::string::npos);
}

TEST(ComputeFiles, MissingOrInvalidIdentityIsReportedByFileName) {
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

TEST(ComputeFiles, StatusFileHasTheDocumentedShape) {
    const Bytes j = status_json(LifecycleState::Unprovisioned, "3F9A2C", true, true, std::nullopt);
    EXPECT_EQ(as_chars(j), R"({"device_id":"3F9A2C","last_result":null,"session_active":true,)"
                           R"("setup_window_open":true,"state":"unprovisioned","v":1})");
}

TEST(ComputeFiles, AKeyInATpmOrTokenIsLoadedThroughItsUri) {
    // R5: device.key.uri instead of device.key; tested with a file: URI, which
    // takes the same OpenSSL store path as a TPM handle or pkcs11: URI.
    TempDir d;
    const fs::path dir = d.path / "identity";
    install_identity(dir);
    fs::remove(dir / "device.key");
    const std::string src = KEYMAKER_SOURCE_DIR;
    put(dir / "device.key.uri", "file:" + src + "/tests/vectors/vector-device.key\n");
    const auto id = load_identity(dir);
    ASSERT_TRUE(id.has_value()) << id.error().message();

    put(dir / "device.key.uri", "file:" + src + "/tests/fixtures/rogue-device.key\n");
    const auto bad = load_identity(dir);
    ASSERT_FALSE(bad.has_value());
    EXPECT_NE(bad.error().message().find("does not belong"), std::string::npos);
    put(dir / "device.key.uri", "file:/nonexistent/device.key\n");
    EXPECT_FALSE(load_identity(dir).has_value());
}
