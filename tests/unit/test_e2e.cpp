// Compute and configurator state machines talking over the simulated BLE link
// (real sockets, real chunking, two threads), with an air capture of every chunk.

#include "helpers.hpp"
#include "keymaker/configurator.hpp"
#include "keymaker/link/sim.hpp"

#include <gtest/gtest.h>
#include <sstream>
#include <thread>
#include <variant>

using namespace keymaker;
using namespace keymaker::test;
using configurator::ConfigEvent;
using configurator::ConfiguratorSession;

namespace {

/// Captures are kept next to the test binary (build/<preset>/tests/) as evidence.
std::string capture_path(const std::string& name) {
    return "air-capture-" + name + ".txt";
}

/// Rebuild one direction's byte stream from the capture, so a secret split
/// across two chunks would still be found.
std::string stream(const std::string& capture, std::string_view dir) {
    std::istringstream in(capture);
    std::string line;
    std::string out;
    while (std::getline(in, line)) {
        if (!line.starts_with(dir)) {
            continue;
        }
        const auto pos = line.find(" 0x");
        if (pos != std::string::npos && line.size() > pos + 6) {
            out += line.substr(pos + 6);
        }
    }
    return out;
}

/// A tiny stand-in compute: serves `sessions` connections; Wi-Fi accepts only kPsk.
void run_compute(link::sim::SimPeripheral& p, std::shared_ptr<const device::DeviceIdentity> id, int sessions) {
    device::MemoryAttemptStore store;
    for (int i = 0; i < sessions; ++i) {
        auto conn = p.accept();
        if (!conn) {
            return;
        }
        device::DeviceSession session(id);
        chunk::Reassembler r;
        bool open = true;
        while (open) {
            auto msg = link::peripheral_recv(**conn, r);
            if (!msg || !*msg) {
                break;
            }
            for (auto& ev : session.handle(**msg, store, kNow)) {
                std::vector<Bytes> replies;
                if (auto* s = std::get_if<device::SendEvent>(&ev)) {
                    replies.push_back(s->bytes);
                } else if (std::holds_alternative<device::CloseEvent>(ev)) {
                    open = false;
                } else {
                    auto& req = std::get<device::RequestEvent>(ev).request;
                    if (std::holds_alternative<device::ScanRequest>(req)) {
                        replies.push_back(
                            session.reply_networks({Network{std::string(kSsid), 84, Security::Wpa2}}).value());
                    } else if (auto* sw = std::get_if<device::SetWifiRequest>(&req)) {
                        const bool ok = sw->creds.psk.view() == kPsk;
                        ResultBody body;
                        body.ok = ok;
                        body.device_id = "3F9A2C";
                        body.ssid = sw->creds.ssid;
                        if (ok) {
                            body.ip = "192.168.50.23";
                        } else {
                            body.reason = FailureReason::WrongPassword;
                        }
                        body.boot_id = "sim";
                        body.uptime_s = 1;
                        replies.push_back(session.reply_status("connecting").value());
                        replies.push_back(session.reply_result(body).value());
                    } else {
                        replies.push_back(session.reply_bye().value());
                    }
                }
                for (const Bytes& b : replies) {
                    if (!link::peripheral_send(**conn, b)) {
                        open = false;
                    }
                }
            }
        }
    }
}

/// Feed device messages to the configurator until something other than Pending/Status.
Result<ConfigEvent> next_event(link::sim::SimCentralConn& conn, chunk::Reassembler& r, ConfiguratorSession& cfg) {
    for (;;) {
        auto msg = link::central_recv(conn, r);
        if (!msg || !*msg) {
            return fail(ErrorKind::Io, "compute hung up");
        }
        auto ev = cfg.handle(**msg);
        if (!ev) {
            return ev;
        }
        if (std::holds_alternative<configurator::Pending>(*ev) ||
            std::holds_alternative<configurator::StatusEvent>(*ev)) {
            continue;
        }
        if (auto* s = std::get_if<configurator::SendBytes>(&*ev)) {
            if (!link::central_send(conn, s->bytes)) {
                return fail(ErrorKind::Io, "send failed");
            }
            continue;
        }
        return ev;
    }
}

WifiCredentials creds(std::string_view psk) {
    return WifiCredentials{std::string(kSsid), Secret(psk), Security::Wpa2, false, std::string("GB")};
}

std::string slurp(const std::string& path) {
    std::ifstream in(path);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

} // namespace

TEST(EndToEnd, ProvisioningOverTheSimulatedLinkLeavesNoPlaintextOnAir) {
    const std::string cap = capture_path("provisioning");
    auto p = link::sim::SimPeripheral::bind(0, "Teton-3F9A2C", 23, link::Capture::create(cap).value()).value();
    const std::uint16_t port = p.port();
    std::thread gw(run_compute, std::ref(p), genuine(), 2); // one scan + one session

    const auto found = link::sim::scan({port}, std::chrono::seconds(2));
    ASSERT_EQ(found, (std::vector<link::sim::Discovered>{{"Teton-3F9A2C", port}}));

    {
        auto conn = link::sim::connect(port).value();
        chunk::Reassembler r;
        auto [cfg, m1] = ConfiguratorSession::start(anchor(), Label::make("3F9A2C", kCode).value(), kNow);
        ASSERT_TRUE(link::central_send(*conn, m1).has_value());
        EXPECT_TRUE(std::holds_alternative<configurator::Authenticated>(next_event(*conn, r, cfg).value()));

        ASSERT_TRUE(link::central_send(*conn, cfg.request_scan().value()).has_value());
        EXPECT_TRUE(std::holds_alternative<configurator::NetworksEvent>(next_event(*conn, r, cfg).value()));

        ASSERT_TRUE(link::central_send(*conn, cfg.request_set_wifi(creds("wrong-password-1")).value()).has_value());
        auto bad = next_event(*conn, r, cfg).value();
        EXPECT_EQ(std::get<configurator::ResultEvent>(bad).result.body.reason, FailureReason::WrongPassword);

        ASSERT_TRUE(link::central_send(*conn, cfg.request_set_wifi(creds(kPsk)).value()).has_value());
        auto good = next_event(*conn, r, cfg).value();
        EXPECT_TRUE(std::get<configurator::ResultEvent>(good).result.body.ok);

        ASSERT_TRUE(link::central_send(*conn, cfg.request_finish().value()).has_value());
        EXPECT_TRUE(std::holds_alternative<configurator::ByeEvent>(next_event(*conn, r, cfg).value()));
    } // connection closed here
    gw.join();

    const std::string air = slurp(cap);
    std::size_t c2d_lines = 0;
    std::istringstream in(air);
    for (std::string line; std::getline(in, line);) {
        c2d_lines += line.starts_with("C->D") ? 1 : 0;
    }
    EXPECT_GT(c2d_lines, 10U) << "MTU 23: many chunks";
    const std::string c2d = stream(air, "C->D"), d2c = stream(air, "D->C");
    for (const std::string_view secret : {kPsk, std::string_view("wrong-password-1"), kCode, kSsid}) {
        EXPECT_EQ(c2d.find(secret), std::string::npos) << secret << " appeared on the air";
        EXPECT_EQ(d2c.find(secret), std::string::npos) << secret << " appeared on the air";
    }
    // Sanity: the stream rebuild works and public data is visible as expected.
    EXPECT_NE(c2d.find(R"({"t":"hello","v":1,"share":)"), std::string::npos);
    EXPECT_NE(d2c.find(R"("device_id":"3F9A2C")"), std::string::npos);
    EXPECT_NE(c2d.find(R"({"t":"confirm","confirm":)"), std::string::npos) << "SPAKE2+ M4";
    EXPECT_NE(c2d.find(R"({"t":"enc","n":1,"iv":)"), std::string::npos);
}

TEST(EndToEnd, ConfiguratorSendsOnlyHelloToAFakeCompute) {
    const std::string cap = capture_path("rogue-device");
    auto p = link::sim::SimPeripheral::bind(0, "Teton-3F9A2C", 185, link::Capture::create(cap).value()).value();
    const std::uint16_t port = p.port();
    std::thread gw(run_compute, std::ref(p),
                   identity("3F9A2C", "tests/fixtures/rogue-device.crt", "tests/fixtures/rogue-device.key"), 1);
    {
        auto conn = link::sim::connect(port).value();
        chunk::Reassembler r;
        auto [cfg, m1] = ConfiguratorSession::start(anchor(), Label::make("3F9A2C", kCode).value(), kNow);
        ASSERT_TRUE(link::central_send(*conn, m1).has_value());
        const auto r2 = next_event(*conn, r, cfg);
        ASSERT_FALSE(r2.has_value());
        EXPECT_EQ(r2.error().kind(), ErrorKind::Certificate);
    }
    gw.join();
    const std::string air = slurp(cap);
    std::vector<std::string> from_cfg;
    std::istringstream in(air);
    for (std::string line; std::getline(in, line);) {
        if (line.starts_with("C->D")) {
            from_cfg.push_back(line);
        }
    }
    ASSERT_EQ(from_cfg.size(), 1U) << "only M1 (one chunk at MTU 185) left the configurator";
    EXPECT_NE(from_cfg.at(0).find(R"("t":"hello")"), std::string::npos);
}
