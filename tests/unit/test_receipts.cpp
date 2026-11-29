// Receipts (CONFIGURATOR §4, §9.3, §9.4): a receipt written by the configurator
// verifies offline with only the CA certificate; any change to what is signed,
// or to who signed it, is detected; the certificate is checked at the time the
// result arrived; and the CSV export quotes fields and defuses spreadsheet formulas.

#include "helpers.hpp"
#include "keymaker/cli/receipts.hpp"

#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <unistd.h>

using namespace keymaker;
using namespace keymaker::test;

namespace {

namespace fs = std::filesystem;

ResultBody success_body(std::string ssid = std::string(kSsid)) {
    return ResultBody{.ok = true,
                      .device_id = "3F9A2C",
                      .ssid = std::move(ssid),
                      .ip = std::string("192.168.50.23"),
                      .gateway = std::string("192.168.50.1"),
                      .gateway_reachable = true,
                      .reason = std::nullopt,
                      .boot_id = "boot-1",
                      .uptime_s = 42};
}

/// A result signed the way the gateway signs it (PROTOCOL §7.3).
configurator::SignedResult sign_result(const device::DeviceIdentity& dev, const ResultBody& body) {
    configurator::SignedResult r;
    r.body = body;
    r.body_bytes = body.to_json();
    r.transcript_hash.fill(0x11);
    r.sig_der = crypto::sign(dev.signing_key, crypto::result_digest(r.transcript_hash, r.body_bytes));
    r.cert_der = dev.cert_der;
    return r;
}

configurator::SignedResult good() {
    return sign_result(*genuine(), success_body());
}

cli::ReceiptCheck check(const Bytes& file) {
    return cli::check_receipt(anchor(), "r.json", file);
}

/// The receipt JSON with one field replaced.
Bytes with_field(const Bytes& file, const std::string& key, const nlohmann::json& value) {
    auto j = nlohmann::json::parse(as_chars(file));
    j[key] = value;
    const std::string text = j.dump();
    return {text.begin(), text.end()};
}

std::string b64(ByteView b) {
    return base64::encode(b);
}

} // namespace

TEST(Receipts, AReceiptFromTheConfiguratorVerifies) {
    const auto c = check(cli::receipt_json(good(), kNow));
    EXPECT_TRUE(c.verified) << c.problem;
    EXPECT_TRUE(c.problem.empty());
    ASSERT_TRUE(c.body.has_value());
    EXPECT_EQ(c.body->ssid, kSsid);
    EXPECT_EQ(c.received_at, kNow);
    EXPECT_FALSE(c.cert_serial.empty());
}

TEST(Receipts, AnyChangeToWhatIsSignedIsDetected) {
    const Bytes file = cli::receipt_json(good(), kNow);
    const configurator::SignedResult r = good();

    ResultBody other = success_body();
    other.ip = "10.0.0.99";
    Bytes sig = r.sig_der;
    sig.back() ^= 1U;
    crypto::Hash th = r.transcript_hash;
    th.at(0) ^= 1U;
    // Same device ID, but a certificate from another CA.
    const Bytes other_cert =
        identity("3F9A2C", "tests/fixtures/rogue-device.crt", "tests/fixtures/rogue-device.key")->cert_der;

    const std::vector<std::pair<std::string, Bytes>> changed{
        {"body", with_field(file, "body", b64(other.to_json()))},
        {"sig", with_field(file, "sig", b64(sig))},
        {"transcript_hash", with_field(file, "transcript_hash", b64(th))},
        {"cert", with_field(file, "cert", b64(other_cert))},
        {"device_id", with_field(file, "device_id", "AAAAAA")},
    };
    for (const auto& [what, bytes] : changed) {
        const auto c = check(bytes);
        EXPECT_FALSE(c.verified) << what;
        EXPECT_FALSE(c.problem.empty()) << what;
    }
}

TEST(Receipts, TheCertificateIsCheckedWhenTheResultArrivedNotToday) {
    // vector-device.crt is valid from 2026-11-26 to 2036-11-23.
    EXPECT_TRUE(check(cli::receipt_json(good(), 2'000'000'000)).verified) << "2033: inside the validity";
    EXPECT_FALSE(check(cli::receipt_json(good(), 1'795'000'000)).verified) << "2026-11-18: before notBefore";
    EXPECT_FALSE(check(cli::receipt_json(good(), 2'200'000'000)).verified) << "2039: after notAfter";
}

TEST(Receipts, ADeviceFromAnotherCaFails) {
    const auto rogue = identity("3F9A2C", "tests/fixtures/rogue-device.crt", "tests/fixtures/rogue-device.key");
    const auto c = check(cli::receipt_json(sign_result(*rogue, success_body()), kNow));
    EXPECT_FALSE(c.verified);
    ASSERT_TRUE(c.body.has_value()) << "the sheet still shows what the file claims";
    EXPECT_EQ(c.body->device_id, "3F9A2C");
    EXPECT_TRUE(c.cert_serial.empty());
}

TEST(Receipts, ASignedFailureIsNotAReceipt) {
    ResultBody b = success_body();
    b.ok = false;
    b.ip.reset();
    b.gateway.reset();
    b.gateway_reachable.reset();
    b.reason = FailureReason::WrongPassword;
    const auto c = check(cli::receipt_json(sign_result(*genuine(), b), kNow));
    EXPECT_FALSE(c.verified);
    EXPECT_NE(c.problem.find("not a success"), std::string::npos);
}

TEST(Receipts, MalformedFilesFailWithAReason) {
    const Bytes file = cli::receipt_json(good(), kNow);
    const std::string short_th = b64(Bytes(16, 0x11));
    for (const Bytes& bad :
         {Bytes{'n', 'o'}, Bytes{'{', '}'}, with_field(file, "v", 2), with_field(file, "transcript_hash", short_th),
          with_field(file, "sig", "%%%"), with_field(file, "received_at", "yesterday")}) {
        const auto c = check(bad);
        EXPECT_FALSE(c.verified);
        EXPECT_FALSE(c.problem.empty());
    }
}

TEST(Receipts, CsvQuotesFieldsAndDefusesFormulas) {
    EXPECT_EQ(cli::csv_field("plain"), "plain");
    EXPECT_EQ(cli::csv_field("a,b"), "\"a,b\"");
    EXPECT_EQ(cli::csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
    EXPECT_EQ(cli::csv_field("two\nlines"), "\"two\nlines\"");
    EXPECT_EQ(cli::csv_field("=cmd|' /C calc'!A0"), "'=cmd|' /C calc'!A0");
    EXPECT_EQ(cli::csv_field("+1"), "'+1");
    EXPECT_EQ(cli::csv_field("-1"), "'-1");
    EXPECT_EQ(cli::csv_field("@SUM(A1)"), "'@SUM(A1)");
    EXPECT_EQ(cli::csv_field("=a,b"), "\"'=a,b\"");
    EXPECT_EQ(cli::csv_field(""), "");

    // An SSID is chosen by whoever runs the network.
    const auto c = check(cli::receipt_json(sign_result(*genuine(), success_body("=HYPERLINK(\"x\")")), kNow));
    ASSERT_TRUE(c.verified);
    const std::string row = cli::csv_row(c);
    EXPECT_NE(row.find("\"'=HYPERLINK(\"\"x\"\")\""), std::string::npos) << row;
    EXPECT_TRUE(row.starts_with("3F9A2C,2027-01-15T08:00:00Z,yes,,"));
    EXPECT_TRUE(row.ends_with("\r\n"));
    EXPECT_TRUE(cli::csv_header().ends_with("\r\n"));
}

TEST(Receipts, IsoTimesAreUtc) {
    EXPECT_EQ(cli::iso8601_utc(0), "1970-01-01T00:00:00Z");
    EXPECT_EQ(cli::iso8601_utc(kNow), "2027-01-15T08:00:00Z");
}

TEST(Receipts, ADirectoryIsCheckedInNameOrderSkippingOtherFiles) {
    const fs::path dir = fs::temp_directory_path() / ("keymaker-receipts-" + std::to_string(::getpid()));
    fs::remove_all(dir);
    fs::create_directories(dir);
    const auto put = [&](const std::string& name, const Bytes& data) {
        std::ofstream(dir / name, std::ios::binary)
            .write(as_chars(data).data(), static_cast<std::streamsize>(data.size()));
    };
    put("b.json", cli::receipt_json(good(), kNow));
    put("a.json", Bytes{'x'});
    put("notes.txt", Bytes{'x'});
    put("c.json", Bytes(70 * 1024, ' '));
    fs::create_directories(dir / "d.json"); // a directory, not a receipt

    auto checks = cli::check_receipts(anchor(), dir);
    ASSERT_TRUE(checks.has_value());
    ASSERT_EQ(checks->size(), 3U);
    EXPECT_EQ(checks->at(0).file, "a.json");
    EXPECT_FALSE(checks->at(0).verified);
    EXPECT_EQ(checks->at(1).file, "b.json");
    EXPECT_TRUE(checks->at(1).verified);
    EXPECT_EQ(checks->at(2).file, "c.json");
    EXPECT_NE(checks->at(2).problem.find("too large"), std::string::npos);

    EXPECT_FALSE(cli::check_receipts(anchor(), dir / "missing").has_value());
    fs::remove_all(dir);
}

TEST(Receipts, SavingNeverOverwrites) {
    const fs::path dir = fs::temp_directory_path() / ("keymaker-save-" + std::to_string(::getpid()));
    fs::remove_all(dir);
    auto first = cli::save_receipt(dir, good(), kNow);
    ASSERT_TRUE(first.has_value());
    EXPECT_EQ(first->filename(), "3F9A2C-1800000000.json");
    EXPECT_FALSE(cli::save_receipt(dir, good(), kNow).has_value());
    fs::remove_all(dir);
}
