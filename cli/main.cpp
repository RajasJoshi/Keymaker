// keymaker: the configurator (ARCHITECTURE §2, Stage 4).
//
//   keymaker                       guided wizard: scan the label, pick or confirm
//                                  the network, type the password
//   keymaker --json                the same engine as JSON Lines on stdin/stdout
//   keymaker factory personalize   a new identity for one gateway (PROVISIONING §1.1)
//
// Secrets never come from arguments or the environment (other local users can
// read both through /proc): the label and the Wi-Fi password are typed, or
// arrive on stdin in JSON mode.

#include "keymaker/cli/catalogue.hpp"
#include "keymaker/cli/engine.hpp"
#include "keymaker/factory.hpp"
#include "keymaker/gateway/files.hpp"

#ifdef KEYMAKER_HAVE_BLUEZ
#include "bluez/bluez_radio.hpp"
#endif

#include <cerrno>
#include <charconv>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <nlohmann/json.hpp>
#include <optional>
#include <span>
#include <sstream>
#include <string>
#include <sys/file.h>
#include <termios.h>
#include <unistd.h>
#include <vector>

namespace keymaker::cli {

namespace {

namespace fs = std::filesystem;
using Json = nlohmann::ordered_json;

constexpr int kExitOk = 0;
constexpr int kExitFailed = 1;
constexpr int kExitUsage = 2;
constexpr int kExitUnconfirmed = 3;

void out(std::string_view s) {
    std::cout << s << std::flush;
}
void err(std::string_view s) {
    std::cerr << s;
}

/// A line from stdin; nullopt at end of input. The caller wipes it if it held a secret.
std::optional<std::string> read_line() {
    std::string line;
    if (!std::getline(std::cin, line)) {
        return std::nullopt;
    }
    return line;
}

void wipe(std::string& s) {
    secure_wipe(s.data(), s.size());
    s.clear();
}

/// A line typed without echo (passwords), when stdin is a terminal.
std::optional<Secret> read_secret_line() {
    termios saved{};
    const bool tty = ::isatty(STDIN_FILENO) == 1 && ::tcgetattr(STDIN_FILENO, &saved) == 0;
    if (tty) {
        termios quiet = saved;
        quiet.c_lflag &= ~static_cast<tcflag_t>(ECHO);
        (void)::tcsetattr(STDIN_FILENO, TCSANOW, &quiet);
    }
    auto line = read_line();
    if (tty) {
        (void)::tcsetattr(STDIN_FILENO, TCSANOW, &saved);
        out("\n");
    }
    if (!line) {
        return std::nullopt;
    }
    Secret s(*line);
    wipe(*line);
    return s;
}

/// "TETON:1;ID=…;CODE=…;" from a barcode scanner, or "3F9A2C 12345-67890" typed.
Result<Label> parse_label_input(std::string_view text) {
    while (!text.empty() && (text.back() == '\r' || text.back() == ' ')) {
        text.remove_suffix(1);
    }
    if (text.starts_with("TETON:")) {
        return Label::parse(text);
    }
    const auto space = text.find(' ');
    if (space == std::string_view::npos) {
        return fail(ErrorKind::Invalid, "scan the label, or type the ID and the code: 3F9A2C 12345-67890");
    }
    return Label::make(text.substr(0, space), text.substr(space + 1));
}

std::string_view signal_word(std::uint8_t signal) {
    if (signal >= 70) {
        return "strong";
    }
    return signal >= 40 ? "fair" : "weak";
}

fs::path default_receipts_dir() {
    const char* data = std::getenv("XDG_DATA_HOME"); // NOLINT(concurrency-mt-unsafe): read once, single thread
    const char* home = std::getenv("HOME");          // NOLINT(concurrency-mt-unsafe)
    if (data != nullptr && *data != '\0') {
        return fs::path(data) / "keymaker" / "receipts";
    }
    return fs::path(home != nullptr ? home : ".") / ".local" / "share" / "keymaker" / "receipts";
}

fs::path default_ca() {
    for (const char* p : {"/usr/share/keymaker/teton-demo-root-ca.crt", KEYMAKER_SOURCE_CA}) {
        if (fs::exists(p)) {
            return p;
        }
    }
    return "/usr/share/keymaker/teton-demo-root-ca.crt";
}

std::optional<std::string> read_text(const fs::path& p) {
    const std::ifstream in(p, std::ios::binary);
    if (!in) {
        return std::nullopt;
    }
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

std::uint64_t unix_now() {
    return static_cast<std::uint64_t>(std::time(nullptr));
}

// ----------------------------------------------------------------- the wizard

class WizardUi final : public Ui {
  public:
    void on_event(const Event& e) override {
        std::visit(
            [](const auto& ev) {
                using T = std::decay_t<decltype(ev)>;
                if constexpr (std::is_same_v<T, Scanning>) {
                    out("  Looking for Teton-" + ev.device_id + " ...");
                } else if constexpr (std::is_same_v<T, Found>) {
                    out(" found\n");
                } else if constexpr (std::is_same_v<T, Authenticating>) {
                    out("  Checking it is a genuine Teton gateway ...");
                } else if constexpr (std::is_same_v<T, Authenticated>) {
                    out(" ok\n");
                } else if constexpr (std::is_same_v<T, Connecting>) {
                    out("  Connecting to " + ev.ssid + " ...\n");
                } else if constexpr (std::is_same_v<T, WifiFailed>) {
                    (void)ev; // shown by retry()
                } else {
                    out("  The connection dropped before the gateway confirmed. Reconnecting ...\n");
                }
            },
            e);
    }

    std::optional<std::string> choose_network(const std::vector<Network>& networks) override {
        if (networks.empty()) {
            out("\n  The gateway sees no networks.\n");
            return std::nullopt;
        }
        out("\n  The gateway can see:\n");
        for (std::size_t i = 0; i < networks.size(); ++i) {
            const Network& n = networks.at(i);
            out("    " + std::to_string(i + 1) + ") " + n.ssid + "  (" + std::string(signal_word(n.signal)) + ", " +
                std::string(to_string(n.security)) + ")\n");
        }
        for (;;) {
            out("  Join which network? [1-" + std::to_string(networks.size()) + ", Enter to cancel]  ");
            auto line = read_line();
            if (!line || line->empty()) {
                return std::nullopt;
            }
            std::size_t choice = 0;
            const char* last = std::to_address(line->cend());
            const auto [end, ec] = std::from_chars(line->data(), last, choice);
            if (ec == std::errc{} && end == last && choice >= 1 && choice <= networks.size()) {
                return networks.at(choice - 1).ssid;
            }
        }
    }

    std::optional<Secret> password(std::string_view ssid) override {
        out("  Wi-Fi password for " + std::string(ssid) + ": ");
        return read_secret_line();
    }

    bool retry(const Failure& f) override {
        out("  " + message(f, device_id) + "\n  Try again? [Y/n]  ");
        auto line = read_line();
        return line && (line->empty() || line->front() == 'y' || line->front() == 'Y');
    }

    std::string device_id;
};

// ----------------------------------------------------------------- JSON mode (ARCHITECTURE §2.3)

void emit(Json j) {
    Json line;
    line["v"] = 1;
    for (const auto& [k, v] : j.items()) {
        line[k] = v;
    }
    out(line.dump() + "\n");
}

Json failure_json(const Failure& f, std::string_view device_id) {
    Json j;
    j["code"] = f.code;
    j["message"] = message(f, device_id);
    if (f.ssid) {
        j["ssid"] = *f.ssid;
    }
    if (f.attempts_left) {
        j["attempts_left"] = *f.attempts_left;
    }
    if (f.retry_after) {
        j["retry_after"] = *f.retry_after;
    }
    return j;
}

/// The next answer line, parsed. Secrets in it are wiped by the caller.
std::optional<Json> read_answer() {
    auto line = read_line();
    if (!line) {
        return std::nullopt;
    }
    Json j = Json::parse(*line, nullptr, false);
    wipe(*line);
    if (j.is_discarded() || !j.is_object()) {
        emit(Json{{"event", "error"}, {"message", "expected one JSON object per line"}});
        return std::nullopt;
    }
    return j;
}

/// Take a string field out of an answer as a Secret and wipe the JSON's copy.
std::optional<Secret> take_secret(Json& j, const char* key) {
    const auto it = j.find(key);
    if (it == j.end() || !it->is_string()) {
        return std::nullopt;
    }
    auto& s = it->get_ref<std::string&>();
    Secret secret(s);
    wipe(s);
    return secret;
}

class JsonUi final : public Ui {
  public:
    void on_event(const Event& e) override {
        std::visit(
            [this](const auto& ev) {
                using T = std::decay_t<decltype(ev)>;
                if constexpr (std::is_same_v<T, Scanning>) {
                    emit(Json{{"event", "scanning"}, {"device_id", ev.device_id}});
                } else if constexpr (std::is_same_v<T, Found>) {
                    emit(Json{{"event", "found"}, {"device_id", ev.device_id}, {"rssi", ev.rssi}});
                } else if constexpr (std::is_same_v<T, Authenticating>) {
                    emit(Json{{"event", "authenticating"}});
                } else if constexpr (std::is_same_v<T, Authenticated>) {
                    emit(Json{{"event", "authenticated"}, {"device_id", ev.device_id}});
                } else if constexpr (std::is_same_v<T, Connecting>) {
                    emit(Json{{"event", "connecting"}, {"ssid", ev.ssid}});
                } else if constexpr (std::is_same_v<T, WifiFailed>) {
                    Json j = failure_json(ev.failure, device_id);
                    j["event"] = "wifi_failed";
                    emit(std::move(j));
                } else {
                    emit(Json{{"event", "reconnecting"}});
                }
            },
            e);
    }

    std::optional<std::string> choose_network(const std::vector<Network>& networks) override {
        Json list = Json::array();
        for (const Network& n : networks) {
            list.push_back(Json{{"ssid", n.ssid}, {"signal", n.signal}, {"security", to_string(n.security)}});
        }
        emit(Json{{"event", "choose_network"}, {"networks", std::move(list)}});
        auto a = read_answer();
        if (!a || a->value("answer", "") != "network" || !a->contains("ssid") || !(*a)["ssid"].is_string()) {
            return std::nullopt;
        }
        return (*a)["ssid"].get<std::string>();
    }

    std::optional<Secret> password(std::string_view ssid) override {
        emit(Json{{"event", "need_password"}, {"ssid", ssid}});
        auto a = read_answer();
        if (!a || a->value("answer", "") != "password") {
            return std::nullopt;
        }
        return take_secret(*a, "psk");
    }

    bool retry(const Failure& f) override {
        Json j = failure_json(f, device_id);
        j["event"] = "need_retry";
        emit(std::move(j));
        auto a = read_answer();
        return a && a->value("answer", "") == "retry" && a->value("retry", false);
    }

    std::string device_id;
};

// ----------------------------------------------------------------- running a job

struct Options {
    bool json = false;
    std::optional<std::string> ssid;
    std::optional<Security> security;
    std::optional<std::string> country;
    bool hidden = false;
    fs::path receipts = default_receipts_dir();
    fs::path ca = default_ca();
    std::string adapter;
    std::vector<std::uint16_t> sim_ports;
};

Result<std::unique_ptr<Radio>> make_radio(const Options& o) {
    if (!o.sim_ports.empty()) {
        return std::unique_ptr<Radio>(std::make_unique<SimRadio>(o.sim_ports));
    }
#ifdef KEYMAKER_HAVE_BLUEZ
    return make_bluez_radio(o.adapter);
#else
    return fail(ErrorKind::Io, "this build has no BlueZ support; use --sim PORT");
#endif
}

int run_job(const Options& o) {
    auto ca_pem = read_text(o.ca);
    auto anchor = ca_pem ? cert::TrustAnchor::from_pem(*ca_pem)
                         : Result<cert::TrustAnchor>(fail(ErrorKind::Io, "cannot read " + o.ca.string()));
    if (!anchor) {
        err("keymaker: trust anchor " + o.ca.string() + ": " + anchor.error().message() + "\n");
        return kExitUsage;
    }

    // The label: scanned or typed, never an argument (it holds the setup code).
    std::optional<Label> label;
    if (o.json) {
        emit(Json{{"event", "need_label"}});
        auto a = read_answer();
        std::optional<Secret> text = a && a->value("answer", "") == "label" ? take_secret(*a, "label") : std::nullopt;
        if (!text) {
            emit(Json{{"event", "failed"}, {"code", "cancelled"}, {"message", "Cancelled."}});
            return kExitFailed;
        }
        auto l = parse_label_input(text->view());
        if (!l) {
            emit(Json{{"event", "failed"}, {"code", "invalid_label"}, {"message", l.error().message()}});
            return kExitFailed;
        }
        label = std::move(*l);
    } else {
        out("keymaker: Wi-Fi setup for Teton gateways\n");
        for (;;) {
            out("Scan the gateway label, or type ID and code (3F9A2C 12345-67890):  ");
            auto line = read_secret_line();
            if (!line || line->view().empty()) {
                return kExitFailed;
            }
            auto l = parse_label_input(line->view());
            if (l) {
                label = std::move(*l);
                break;
            }
            out("  " + l.error().message() + "\n");
        }
    }

    auto radio = make_radio(o);
    if (!radio) {
        if (o.json) {
            emit(Json{{"event", "failed"}, {"code", "no_radio"}, {"message", radio.error().message()}});
        } else {
            err("keymaker: " + radio.error().message() + "\n");
        }
        return kExitFailed;
    }
    Engine engine(**radio, std::move(*anchor));
    const Job job{
        .label = std::move(*label), .ssid = o.ssid, .security = o.security, .country = o.country, .hidden = o.hidden};
    const std::string id = job.label.device_id;

    WizardUi wizard;
    JsonUi json_ui;
    wizard.device_id = id;
    json_ui.device_id = id;
    Ui& ui = o.json ? static_cast<Ui&>(json_ui) : static_cast<Ui&>(wizard);
    const Outcome result = engine.run(job, ui);

    if (!result.ok || !result.receipt) {
        const Failure f = result.failure.value_or(Failure{.code = "protocol",
                                                          .attempts_left = std::nullopt,
                                                          .retry_after = std::nullopt,
                                                          .ssid = std::nullopt,
                                                          .detail = {},
                                                          .retryable = false});
        if (o.json) {
            Json j = failure_json(f, id);
            j["event"] = "failed";
            emit(std::move(j));
        } else {
            out("\n✘ " + message(f, id) + "\n");
        }
        return kExitFailed;
    }
    const auto& body = result.receipt->body;
    auto saved = save_receipt(o.receipts, *result.receipt, unix_now());
    if (o.json) {
        Json j{{"event", "succeeded"},
               {"device_id", id},
               {"ssid", body.ssid},
               {"ip", body.ip.value_or("")},
               {"confirmed", result.confirmed}};
        j["receipt"] = saved ? saved->string() : std::string();
        emit(std::move(j));
    } else {
        if (result.confirmed) {
            out("\n✔ Teton-" + id + " is online on " + body.ssid + ", IP " + body.ip.value_or("?") + ".\n");
        } else {
            out("\n✔ Teton-" + id + " joined " + body.ssid + " (IP " + body.ip.value_or("?") +
                "). Its confirmation was lost, but it stopped advertising, so it most likely finished setup.\n");
        }
        out(saved ? "  Receipt saved: " + saved->string() + "\n"
                  : "  Could not save the receipt: " + saved.error().message() + "\n");
    }
    return result.confirmed ? kExitOk : kExitUnconfirmed;
}

// ----------------------------------------------------------------- factory personalize

/// Next ID from a counter file (6 hex digits), incremented under a lock, so
/// two stations sharing the file never hand out the same ID.
Result<std::string> allocate_id(const fs::path& counter) {
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg): open() takes the mode as a vararg
    const int fd = ::open(counter.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0 || ::flock(fd, LOCK_EX) != 0) {
        return fail(ErrorKind::Io, "cannot lock " + counter.string());
    }
    std::array<char, 16> buf{};
    const ssize_t n = ::read(fd, buf.data(), buf.size() - 1);
    std::uint32_t next = 1;
    if (n > 0) {
        const std::string text(buf.data(), static_cast<std::size_t>(n));
        const auto [p, ec] = std::from_chars(text.data(), std::to_address(text.cend()), next, 16);
        if (ec != std::errc{} || next == 0 || next > 0xFFFFFF) {
            (void)::close(fd);
            return fail(ErrorKind::Io, counter.string() + " does not hold a 6-digit hex counter");
        }
        (void)p;
    }
    std::array<char, 8> id{};
    (void)std::snprintf(id.data(), id.size(), "%06X", next); // NOLINT(cppcoreguidelines-pro-type-vararg)
    std::array<char, 8> after{};
    const int len = std::snprintf(after.data(), after.size(), "%06X\n", next + 1); // NOLINT
    if (::ftruncate(fd, 0) != 0 || ::pwrite(fd, after.data(), static_cast<std::size_t>(len), 0) != len ||
        ::fsync(fd) != 0) {
        (void)::close(fd);
        return fail(ErrorKind::Io, "cannot update " + counter.string());
    }
    (void)::close(fd); // releases the lock
    return std::string(id.data());
}

int factory_personalize(std::span<char*> args) {
    std::optional<fs::path> ca_cert;
    std::optional<fs::path> ca_key;
    std::optional<std::string> device_id;
    std::optional<fs::path> counter;
    fs::path out_dir = ".";
    std::uint32_t days = 3650;
    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string_view a(args[i]);
        const auto value = [&] -> std::optional<std::string> {
            return i + 1 < args.size() ? std::optional<std::string>(args[++i]) : std::nullopt;
        };
        if (a == "--ca-cert") {
            ca_cert = value();
        } else if (a == "--ca-key") {
            ca_key = value();
        } else if (a == "--device-id") {
            device_id = value();
        } else if (a == "--counter") {
            counter = value();
        } else if (a == "--out") {
            out_dir = value().value_or(".");
        } else if (a == "--validity-days") {
            const auto v = value().value_or("");
            (void)std::from_chars(v.data(), std::to_address(v.cend()), days);
        } else {
            err("keymaker factory personalize: unknown option " + std::string(a) + "\n");
            return kExitUsage;
        }
    }
    if (!ca_cert || !ca_key || (device_id.has_value() == counter.has_value())) {
        err("usage: keymaker factory personalize --ca-cert FILE --ca-key FILE (--device-id ID | --counter FILE)\n"
            "                                    [--out DIR] [--validity-days N]\n");
        return kExitUsage;
    }
    auto cert_pem = read_text(*ca_cert);
    auto key_pem = read_text(*ca_key);
    if (!cert_pem || !key_pem) {
        err("keymaker: cannot read the CA certificate or key\n");
        return kExitFailed;
    }
    auto ca = factory::CaSigner::from_pem(*cert_pem, *key_pem);
    wipe(*key_pem);
    if (!ca) {
        err("keymaker: " + ca.error().message() + "\n");
        return kExitFailed;
    }
    if (counter) {
        auto id = allocate_id(*counter);
        if (!id) {
            err("keymaker: " + id.error().message() + "\n");
            return kExitFailed;
        }
        device_id = *id;
    }
    auto ident = factory::personalize(*ca, *device_id, unix_now(), days);
    if (!ident) {
        err("keymaker: " + ident.error().message() + "\n");
        return kExitFailed;
    }
    const fs::path dir = out_dir / ident->device_id;
    std::error_code ec;
    if (!fs::create_directories(dir, ec) || ec) {
        err("keymaker: " + dir.string() + " already exists or cannot be created\n");
        return kExitFailed;
    }
    fs::permissions(dir, fs::perms::owner_all, ec);
    const Secret qr = ident->label_qr();
    const Secret human(ident->setup_code.formatted()); // named: views below must not outlive it
    const std::string id_line = ident->device_id + "\n";
    SecureBytes label;
    for (const std::string_view part : {qr.view(), std::string_view("\n"), human.view(), std::string_view("\n")}) {
        label.insert(label.end(), part.begin(), part.end());
    }
    for (const auto& [name, data, mode] : std::initializer_list<std::tuple<const char*, ByteView, unsigned>>{
             {"device-id", as_bytes(id_line), 0600},
             {"device.crt", as_bytes(ident->cert_pem), 0644},
             {"device.key", ident->key_pem, 0600},
             {"verifier.json", ident->verifier_json, 0600},
             {"label.txt", label, 0600}}) {
        if (auto w = gateway::atomic_write(dir / name, data, mode); !w) {
            err("keymaker: " + w.error().message() + "\n");
            return kExitFailed;
        }
    }
    out("Teton-" + ident->device_id + ": identity written to " + dir.string() + "\n" +
        "  Copy device-id, device.crt, device.key and verifier.json to the gateway's\n"
        "  /var/lib/keymaker/identity/ (owner keymaker, mode 0600), print label.txt onto\n"
        "  its label, then delete " +
        dir.string() + " from this station.\n");
    return kExitOk;
}

// ----------------------------------------------------------------- arguments

constexpr std::string_view kUsage =
    "usage: keymaker [--json] [--ssid SSID] [--security wpa2|wpa3|wpa2/wpa3|open] [--country CC]\n"
    "                [--hidden] [--receipts DIR] [--ca FILE] [--adapter hciN] [--sim PORT ...]\n"
    "       keymaker factory personalize --ca-cert FILE --ca-key FILE (--device-id ID | --counter FILE)\n"
    "                                    [--out DIR] [--validity-days N]\n"
    "       keymaker --version\n"
    "The label and the Wi-Fi password are typed (or sent on stdin with --json), never given as arguments.\n"
    "Exit: 0 online, 1 failed, 2 usage, 3 joined but not confirmed.\n";

int main_impl(std::span<char*> args) {
    if (args.size() >= 3 && std::string_view(args[1]) == "factory" && std::string_view(args[2]) == "personalize") {
        return factory_personalize(args.subspan(3));
    }
    Options o;
    for (std::size_t i = 1; i < args.size(); ++i) {
        const std::string_view a(args[i]);
        const auto value = [&] -> std::optional<std::string> {
            return i + 1 < args.size() ? std::optional<std::string>(args[++i]) : std::nullopt;
        };
        if (a == "--json") {
            o.json = true;
        } else if (a == "--ssid") {
            o.ssid = value();
        } else if (a == "--security") {
            const auto v = value();
            o.security = v ? security_from_string(*v) : std::nullopt;
            if (!o.security) {
                err("keymaker: --security must be wpa2, wpa3, wpa2/wpa3 or open\n");
                return kExitUsage;
            }
        } else if (a == "--country") {
            o.country = value();
        } else if (a == "--hidden") {
            o.hidden = true;
        } else if (a == "--receipts") {
            o.receipts = value().value_or(o.receipts.string());
        } else if (a == "--ca") {
            o.ca = value().value_or(o.ca.string());
        } else if (a == "--adapter") {
            o.adapter = value().value_or("");
        } else if (a == "--sim") {
            const auto v = value().value_or("");
            std::uint16_t port = 0;
            const auto [p, ec] = std::from_chars(v.data(), std::to_address(v.cend()), port);
            if (ec != std::errc{} || port == 0) {
                err("keymaker: --sim needs a port\n");
                return kExitUsage;
            }
            (void)p;
            o.sim_ports.push_back(port);
        } else if (a == "--version") {
            out("keymaker " KEYMAKER_VERSION "\n");
            return kExitOk;
        } else if (a == "--help" || a == "-h") {
            out(kUsage);
            return kExitOk;
        } else {
            err("keymaker: unknown option " + std::string(a) + "\n" + std::string(kUsage));
            return kExitUsage;
        }
    }
    return run_job(o);
}

} // namespace

} // namespace keymaker::cli

// NOLINTNEXTLINE(bugprone-exception-escape): only allocation failure can throw here; terminating is right then
int main(int argc, char** argv) {
    // C-interop: argv has exactly argc entries.
#pragma clang unsafe_buffer_usage begin
    const std::span<char*> args(argv, static_cast<std::size_t>(argc));
#pragma clang unsafe_buffer_usage end
    return keymaker::cli::main_impl(args);
}
