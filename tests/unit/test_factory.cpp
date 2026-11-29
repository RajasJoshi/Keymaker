// Factory personalization (PROVISIONING §1.1): a fresh identity must load on
// the gateway, pass the configurator's certificate check, and complete a real
// SPAKE2+ handshake with the code on its own label.

#include "helpers.hpp"
#include "keymaker/configurator.hpp"
#include "keymaker/device.hpp"
#include "keymaker/factory.hpp"
#include "keymaker/gateway/files.hpp"

#include <filesystem>
#include <gtest/gtest.h>
#include <set>
#include <stdlib.h>

using namespace keymaker;
using namespace keymaker::test;
namespace fs = std::filesystem;

namespace {

factory::CaSigner demo_ca() {
    return factory::CaSigner::from_pem(read_file("demo/pki/teton-demo-root-ca.crt"),
                                       read_file("demo/pki/teton-demo-root-ca.key"))
        .value();
}

struct TempDir {
    fs::path path;
    TempDir() {
        std::string tmpl = (fs::temp_directory_path() / "keymaker-factory-XXXXXX").string();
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

/// Run the handshake between a configurator holding `label` and a device with `id`.
Result<configurator::ConfigEvent> handshake(const std::shared_ptr<const device::DeviceIdentity>& id,
                                            const Label& label) {
    device::DeviceSession dev(id);
    device::MemoryAttemptStore attempts;
    auto [cfg, m1] = configurator::ConfiguratorSession::start(anchor(), label, kNow);
    Bytes to_device = std::move(m1);
    for (int round = 0; round < 4; ++round) {
        std::vector<Bytes> replies;
        for (auto& e : dev.handle(to_device, attempts, kNow)) {
            if (auto* s = std::get_if<device::SendEvent>(&e)) {
                replies.push_back(std::move(s->bytes));
            }
        }
        std::optional<Bytes> next;
        for (const Bytes& r : replies) {
            auto ev = cfg.handle(r);
            if (!ev) {
                return ev;
            }
            if (auto* send = std::get_if<configurator::SendBytes>(&*ev)) {
                next = send->bytes;
            } else if (!std::holds_alternative<configurator::Pending>(*ev)) {
                return ev;
            }
        }
        if (!next) {
            return configurator::Pending{};
        }
        to_device = std::move(*next);
    }
    return configurator::Pending{};
}

} // namespace

TEST(Factory, SetupCodesAreTenUniformDigits) {
    std::set<std::string> seen;
    std::array<int, 10> counts{};
    for (int i = 0; i < 500; ++i) {
        const SetupCode c = SetupCode::random();
        ASSERT_EQ(c.digits().size(), kSetupCodeDigits);
        for (const char d : c.digits()) {
            ASSERT_TRUE(d >= '0' && d <= '9');
            ++counts.at(static_cast<std::size_t>(d - '0'));
        }
        seen.emplace(c.digits());
    }
    EXPECT_EQ(seen.size(), 500U) << "codes must not repeat";
    for (const int n : counts) {
        EXPECT_GT(n, 350) << "every digit appears (5000 digits, about 500 each)";
        EXPECT_LT(n, 650);
    }
}

TEST(Factory, PersonalizedIdentityLoadsVerifiesAndCompletesTheHandshake) {
    const auto ca = demo_ca();
    auto ident = factory::personalize(ca, "7C21E0", kNow).value();
    EXPECT_EQ(ident.device_id, "7C21E0");
    EXPECT_FALSE(contains(ident.verifier_json, ident.setup_code.digits())) << "the record never holds the code";

    // Written as the factory tool writes it, then loaded as the gateway loads it.
    TempDir d;
    const fs::path dir = d.path / "identity";
    fs::create_directory(dir);
    ASSERT_TRUE(gateway::atomic_write(dir / "device-id", as_bytes("7C21E0\n"), 0600).has_value());
    ASSERT_TRUE(gateway::atomic_write(dir / "device.crt", as_bytes(ident.cert_pem), 0600).has_value());
    ASSERT_TRUE(gateway::atomic_write(dir / "device.key", ident.key_pem, 0600).has_value());
    ASSERT_TRUE(gateway::atomic_write(dir / "verifier.json", ident.verifier_json, 0600).has_value());
    auto loaded = gateway::load_identity(dir);
    ASSERT_TRUE(loaded.has_value()) << loaded.error().message();

    // The configurator accepts the certificate for this ID only.
    const auto& id = *loaded;
    EXPECT_TRUE(cert::verify_device_cert(anchor(), id->cert_der, "7C21E0", "7C21E0", kNow + 60).has_value());
    EXPECT_EQ(cert::verify_device_cert(anchor(), id->cert_der, "7C21E0", "3F9A2C", kNow + 60).error().kind(),
              ErrorKind::WrongDevice);

    // The label's code authenticates; any other code does not.
    const Label label = Label::parse(ident.label_qr().view()).value();
    EXPECT_EQ(label.device_id, "7C21E0");
    auto ok = handshake(id, label);
    ASSERT_TRUE(ok.has_value()) << ok.error().message();
    EXPECT_TRUE(std::holds_alternative<configurator::Authenticated>(*ok));

    std::string other(ident.setup_code.digits());
    other.back() = other.back() == '0' ? '1' : '0';
    auto bad = handshake(id, Label::make("7C21E0", other).value());
    EXPECT_FALSE(bad.has_value() && std::holds_alternative<configurator::Authenticated>(*bad));
}

TEST(Factory, TwoIdentitiesShareNothing) {
    const auto ca = demo_ca();
    const auto a = factory::personalize(ca, "000001", kNow).value();
    const auto b = factory::personalize(ca, "000002", kNow).value();
    EXPECT_NE(a.cert_pem, b.cert_pem);
    EXPECT_NE(a.key_pem, b.key_pem);
    EXPECT_NE(a.setup_code.digits(), b.setup_code.digits());
}

TEST(Factory, RefusesBadInput) {
    const auto ca = demo_ca();
    EXPECT_FALSE(factory::personalize(ca, "3f9a2c", kNow).has_value()) << "lowercase";
    EXPECT_FALSE(factory::personalize(ca, "3F9A2", kNow).has_value()) << "five characters";
    EXPECT_FALSE(factory::personalize(ca, "3F9A2C", kNow, 0).has_value()) << "zero validity";
    // The vector device key does not belong to the CA certificate.
    EXPECT_FALSE(factory::CaSigner::from_pem(read_file("demo/pki/teton-demo-root-ca.crt"),
                                             read_file("tests/vectors/vector-device.key"))
                     .has_value());
    // A device certificate is not a CA.
    EXPECT_FALSE(factory::CaSigner::from_pem(read_file("tests/vectors/vector-device.crt"),
                                             read_file("tests/vectors/vector-device.key"))
                     .has_value());
}
