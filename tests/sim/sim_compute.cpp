// keymaker_sim_compute: the real compute agent core (compute::Agent) over the
// simulated BLE link, for testing configurators without radios. TEST ONLY:
// demo identity, in-memory state, and a fake NetworkManager that accepts one
// password. Not packaged.
//
//   keymaker_sim_compute [--code 4821390756] [--identity DIR]
//
// Prints "PORT <n>" once listening on 127.0.0.1, serves one configurator, and
// exits 0 if that session left the compute provisioned, 3 otherwise. The
// accepted Wi-Fi password is $KEYMAKER_SIM_PSK (default: the demo password),
// read from the environment so it never appears on a command line.

#include "keymaker/compute/agent.hpp"
#include "keymaker/compute/files.hpp"
#include "keymaker/label.hpp"
#include "keymaker/link/sim.hpp"
#include "keymaker/spake2plus.hpp"

#include <cstdio>
#include <cstdlib>
#include <deque>
#include <fstream>
#include <span>
#include <sstream>
#include <string>

using namespace keymaker;
using namespace keymaker::compute;

namespace {

std::string read_text(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

Result<std::shared_ptr<const device::DeviceIdentity>> demo_identity(std::string_view code_text) {
    const std::string src = KEYMAKER_SOURCE_DIR;
    auto code = SetupCode::parse(code_text);
    if (!code) {
        return keymaker::fail(code.error());
    }
    return device::DeviceIdentity::from_pem("3F9A2C", read_text(src + "/tests/vectors/vector-device.crt"),
                                            read_text(src + "/tests/vectors/vector-device.key"),
                                            spake2plus::make_record(spake2plus::derive_secrets(*code, "3F9A2C")));
}

int serve(std::string_view code_text, std::string_view identity_dir) {
    // --identity: a directory as `keymaker factory personalize` writes it, loaded
    // exactly as the real compute loads /var/lib/keymaker/identity.
    auto id = identity_dir.empty() ? demo_identity(code_text) : load_identity(std::string(identity_dir));
    if (!id) {
        std::fprintf(stderr, "sim compute: %s\n", id.error().message().c_str()); // NOLINT
        return 2;
    }
    const char* env_psk = std::getenv("KEYMAKER_SIM_PSK"); // NOLINT(concurrency-mt-unsafe): single-threaded tool
    const Secret right_psk(env_psk != nullptr ? env_psk : "Wing4-Clinical!");

    device::MemoryAttemptStore attempts;
    MemoryStateStore store;
    Agent agent(*id, attempts, store, "sim-boot");
    std::uint64_t mono = 1'000;
    const auto now = [&mono] { return Clock{.mono_ms = mono, .unix_s = 1'800'000'000}; };
    (void)agent.start(now());

    auto peripheral = link::sim::SimPeripheral::bind(0, "Teton-" + (*id)->device_id, 185, nullptr);
    if (!peripheral) {
        std::fprintf(stderr, "sim compute: %s\n", peripheral.error().message().c_str()); // NOLINT
        return 2;
    }
    std::fprintf(stdout, "PORT %u\n", static_cast<unsigned>(peripheral->port())); // NOLINT
    (void)std::fflush(stdout);
    // A connection that writes nothing is a scan probe (link/sim.hpp: what
    // "is it advertising?" looks like on the simulated link): keep accepting.
    for (int conn_no = 0;; ++conn_no) {
        auto conn = peripheral->accept();
        if (!conn) {
            return 2;
        }
        const ConnId cid = "sim-" + std::to_string(conn_no);
        bool wrote = false;
        std::deque<Action> todo;
        const auto take = [&todo](Actions a) {
            for (Action& x : a) {
                todo.push_back(std::move(x));
            }
        };
        take(agent.on_connected(cid, now()));
        bool connected = true;
        while (connected) {
            // Carry out the agent's actions; the fake NetworkManager answers at once.
            while (!todo.empty()) {
                Action a = std::move(todo.front());
                todo.pop_front();
                if (auto* n = std::get_if<Notify>(&a)) {
                    (void)(*conn)->notify(n->chunk);
                } else if (std::holds_alternative<Disconnect>(a)) {
                    connected = false;
                } else if (std::holds_alternative<RequestScan>(a)) {
                    take(agent.on_scan_result(std::vector<Network>{{"StMarys-Devices", 84, Security::Wpa2},
                                                                   {"StMarys-Guest", 40, Security::Open}},
                                              now()));
                } else if (auto* w = std::get_if<ApplyWifi>(&a)) {
                    WifiOutcome o;
                    o.ok = w->creds.psk == right_psk;
                    if (o.ok) {
                        o.ip = "192.168.50.23";
                        o.gateway = "192.168.50.1";
                        o.gateway_reachable = true;
                        o.connection_uuid = "sim-uuid";
                    } else {
                        o.reason = FailureReason::WrongPassword;
                    }
                    take(agent.on_wifi_result(o, now()));
                }
            }
            if (!connected) {
                break;
            }
            auto chunk = (*conn)->next_write();
            if (!chunk || !chunk->has_value()) {
                take(agent.on_disconnected(cid, now()));
                connected = false;
                continue;
            }
            mono += 10;
            wrote = true;
            auto w = agent.on_write(cid, **chunk, (*conn)->mtu(), now());
            take(std::move(w.actions));
        }
        if (wrote) {
            break;
        }
    }
    // The agent decides provisioning synchronously when the session ends; the
    // actions still queued (Bluetooth off, publish) need no radio here.
    return agent.status().state == LifecycleState::Provisioned ? 0 : 3;
}

} // namespace

// NOLINTNEXTLINE(bugprone-exception-escape): test tool; allocation failure may terminate
int main(int argc, char** argv) {
#pragma clang unsafe_buffer_usage begin
    const std::span<char*> args(argv, static_cast<std::size_t>(argc)); // C-interop: argv has argc entries
#pragma clang unsafe_buffer_usage end
    std::string_view code = "4821390756";
    std::string_view identity;
    for (std::size_t i = 1; i + 1 < args.size(); i += 2) {
        if (std::string_view(args[i]) == "--code") {
            code = args[i + 1];
        } else if (std::string_view(args[i]) == "--identity") {
            identity = args[i + 1];
        }
    }
    return serve(code, identity);
}
