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
#include <set>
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

/// A result signed the way the compute signs it (PROTOCOL §7.3).
configurator::SignedResult sign_result(const device::DeviceIdentity& dev, const ResultBody& body,
                                       std::uint8_t session = 0x11) {
    configurator::SignedResult r;
    r.body = body;
    r.body_bytes = body.to_json();
    r.transcript_hash.fill(session); // stands in for the session's transcript hash
    r.sig_der = crypto::sign(dev.signing_key, crypto::result_digest(r.transcript_hash, r.body_bytes));
    r.cert_der = dev.cert_der;
    return r;
}

configurator::SignedResult good() {
    return sign_result(*genuine(), success_body());
}

std::string read_file_abs(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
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
    EXPECT_EQ(cli::csv_field("two\nlines"), "two\\x0Alines") << "control characters are escaped";
    EXPECT_EQ(cli::csv_field("\n=1+1"), "\\x0A=1+1") << "a leading LF cannot hide a formula";
    EXPECT_EQ(cli::csv_field("\t=1"), "\\x09=1");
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

TEST(Receipts, SavingNeverOverwritesAndKeepsSameSecondResults) {
    const fs::path dir = fs::temp_directory_path() / ("keymaker-save-" + std::to_string(::getpid()));
    fs::remove_all(dir);
    auto first = cli::save_receipt(dir, good(), kNow);
    ASSERT_TRUE(first.has_value());
    EXPECT_EQ(first->filename(), "3F9A2C-1800000000.json");
    const std::string before = read_file_abs(*first);
    auto second = cli::save_receipt(dir, good(), kNow); // same device, same second
    ASSERT_TRUE(second.has_value());
    EXPECT_EQ(second->filename(), "3F9A2C-1800000000-2.json");
    EXPECT_EQ(read_file_abs(*first), before) << "the first receipt is untouched";
    std::size_t files = 0;
    for (const auto& e : fs::directory_iterator(dir)) {
        EXPECT_NE(e.path().extension(), ".tmp") << "no temporary file is left behind";
        ++files;
    }
    EXPECT_EQ(files, 2U);

    const fs::path csv = dir / "out.csv";
    ASSERT_TRUE(cli::write_new_file(csv, as_bytes(std::string_view("a\r\n")), 0644).has_value());
    EXPECT_FALSE(cli::write_new_file(csv, as_bytes(std::string_view("b\r\n")), 0644).has_value());
    EXPECT_EQ(read_file_abs(csv), "a\r\n");
    fs::remove_all(dir);
}

TEST(Receipts, ACopiedReceiptIsADuplicate) {
    const fs::path dir = fs::temp_directory_path() / ("keymaker-dup-" + std::to_string(::getpid()));
    fs::remove_all(dir);
    fs::create_directories(dir);
    const configurator::SignedResult r = good();
    const auto put = [&](const std::string& name, const Bytes& data) {
        std::ofstream(dir / name, std::ios::binary)
            .write(as_chars(data).data(), static_cast<std::streamsize>(data.size()));
    };
    put("a.json", cli::receipt_json(r, kNow));
    put("b.json", cli::receipt_json(r, kNow + 3600)); // a copy with an edited received_at
    put("c.json", cli::receipt_json(sign_result(*genuine(), success_body(), 0x22), kNow)); // another session
    auto checks = cli::check_receipts(anchor(), dir);
    ASSERT_TRUE(checks.has_value());
    ASSERT_EQ(checks->size(), 3U);
    EXPECT_TRUE(checks->at(0).verified);
    EXPECT_FALSE(checks->at(1).verified);
    EXPECT_EQ(checks->at(1).problem, "duplicate of a.json");
    EXPECT_TRUE(checks->at(2).verified) << "the same device in another session is a new result: "
                                        << checks->at(2).problem;
    fs::remove_all(dir);
}

TEST(Receipts, TerminalOutputCannotCarryEscapeSequences) {
    EXPECT_EQ(cli::terminal_safe("plain Wi-Fi \xC3\xA9"), "plain Wi-Fi \xC3\xA9") << "UTF-8 text stays";
    EXPECT_EQ(cli::terminal_safe("\x1B[31mred"), "\\x1B[31mred");
    EXPECT_EQ(cli::terminal_safe("a\rb\x7F"), "a\\x0Db\\x7F");
    EXPECT_EQ(cli::terminal_safe("\xC2\x9B"
                                 "2J"),
              "\\u009B2J")
        << "UTF-8 C1 CSI";
}

TEST(Receipts, ResultsAndExportsCarryOnlyTechnicalFields) {
    // SECURITY_MODEL G13 / R20: a result, a receipt and a CSV row hold network
    // facts only, never a person, a room or free text.
    const std::set<std::string> allowed{"ok",     "device_id", "ssid",    "ip", "gateway", "gateway_reachable",
                                        "reason", "boot_id",   "uptime_s"};
    ResultBody failure = success_body();
    failure.ok = false;
    failure.reason = FailureReason::WrongPassword;
    for (const ResultBody& b : {success_body(), failure}) {
        const Bytes json = b.to_json();
        const auto j = nlohmann::json::parse(json.begin(), json.end());
        for (const auto& [key, value] : j.items()) {
            EXPECT_TRUE(allowed.contains(key)) << "unexpected result field " << key;
        }
    }
    EXPECT_EQ(cli::csv_header(), "device_id,received_at_utc,verified,problem,ssid,ip,router,router_reachable,boot_id,"
                                 "uptime_s,cert_serial,file\r\n")
        << "a new CSV column needs a G13 review first";
}
