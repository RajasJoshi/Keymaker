// keymaker: the configurator (ARCHITECTURE §2, CONFIGURATOR.md).
//
//   keymaker                       guided wizard: scan the setup card, pick or confirm
//                                  the network, type the password
//   keymaker --json                the same engine as JSON Lines on stdin/stdout
//   keymaker --loop                one compute after another
//   keymaker verify-receipts       re-check receipts offline with the CA only
//   keymaker export-csv            receipts as a verified CSV handover sheet
//   keymaker factory personalize   a new identity for one compute (PROVISIONING §1.1)
//
// Secrets never come from arguments or the environment (other local users can
// read both through /proc): the setup card and the Wi-Fi password are typed, or
// arrive on stdin in JSON mode.

#include "keymaker/cli/catalogue.hpp"
#include "keymaker/cli/engine.hpp"
#include "keymaker/cli/receipts.hpp"
#include "keymaker/compute/files.hpp"
#include "keymaker/factory.hpp"

#ifdef KEYMAKER_HAVE_BLUEZ
#include "bluez/bluez_radio.hpp"
#endif

#include <algorithm>
#include <array>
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
#include <pwd.h>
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
        return fail(ErrorKind::Invalid, "scan the setup card, or type the ID and the code: 3F9A2C 12345-67890");
    }
    return Label::make(text.substr(0, space), text.substr(space + 1));
}

std::string_view signal_word(std::uint8_t signal) {
    if (signal >= 70) {
        return "strong";
    }
    return signal >= 40 ? "fair" : "weak";
}

/// A directory named by the environment or the password database, used only
/// when it is an absolute path with no ".." component (the XDG Base Directory
/// spec: a relative value is invalid and must be ignored). Normalised.
std::optional<fs::path> absolute_dir(const char* value) {
    if (value == nullptr || *value == '\0') {
        return std::nullopt;
    }
    const fs::path p(value);
    if (!p.is_absolute() || std::ranges::any_of(p, [](const fs::path& part) { return part == ".."; })) {
        return std::nullopt;
    }
    return p.lexically_normal();
}

/// The user's home directory from the password database, not $HOME.
fs::path home_dir() {
    std::array<char, 4096> buf{};
    passwd pw{};
    passwd* found = nullptr;
    if (::getpwuid_r(::getuid(), &pw, buf.data(), buf.size(), &found) == 0 && found != nullptr) {
        if (auto dir = absolute_dir(found->pw_dir)) {
            return *dir;
        }
    }
    return "."; // no home: receipts go below the working directory
}

/// $XDG_DATA_HOME/keymaker/receipts, else ~/.local/share/keymaker/receipts.
fs::path default_receipts_dir() {
    if (auto data = absolute_dir(std::getenv("XDG_DATA_HOME"))) { // NOLINT(concurrency-mt-unsafe): read once
        return *data / "keymaker" / "receipts";
    }
    return home_dir() / ".local" / "share" / "keymaker" / "receipts";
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
                    out("  Checking it is a genuine Teton compute ...");
                } else if constexpr (std::is_same_v<T, Authenticated>) {
                    out(" ok\n");
                } else if constexpr (std::is_same_v<T, NetworkSeen>) {
                    out("  The compute can see " + ev.ssid + " (" + std::string(signal_word(ev.signal)) +
                        " signal).\n");
                } else if constexpr (std::is_same_v<T, Connecting>) {
                    out("  Connecting to " + ev.ssid + " ...\n");
                } else if constexpr (std::is_same_v<T, WifiFailed>) {
                    (void)ev; // shown by retry()
                } else {
                    out("  The connection dropped before the compute confirmed. Reconnecting ...\n");
                }
            },
            e);
    }

    std::optional<std::string> choose_network(const std::vector<Network>& networks) override {
        if (networks.empty()) {
            out("\n  The compute sees no networks.\n");
            return std::nullopt;
        }
        out("\n  The compute can see:\n");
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
                } else if constexpr (std::is_same_v<T, NetworkSeen>) {
                    emit(Json{{"event", "network_seen"}, {"ssid", ev.ssid}, {"signal", ev.signal}});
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

// ----------------------------------------------------------------- running jobs

struct Options {
    bool json = false;
    bool loop = false;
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

Result<cert::TrustAnchor> load_anchor(const fs::path& ca) {
    auto pem = read_text(ca);
    if (!pem) {
        return fail(ErrorKind::Io, "cannot read " + ca.string());
    }
    return cert::TrustAnchor::from_pem(*pem);
}

/// A failure before any compute was reached (no radio...).
void report_error(bool json, std::string_view code, const std::string& text) {
    if (json) {
        emit(Json{{"event", "failed"}, {"code", code}, {"message", text}});
    } else {
        err("keymaker: " + text + "\n");
    }
}

/// What the technician (or the script) gave when asked for a label.
struct LabelInput {
    std::optional<Label> label; // nullopt: stop
    bool invalid = false;       // JSON mode: an answer that is neither a label nor `stop`
    bool reported = false;      // a failure event was already shown
};

/// The next label, scanned or typed (never an argument: it holds the setup
/// code). No label means stop: end of input, Enter, or `stop` with --loop.
LabelInput next_label(const Options& o, bool first) {
    LabelInput in;
    if (o.json) {
        for (;;) {
            emit(Json{{"event", "need_label"}});
            auto a = read_answer(); // nullopt: end of input, or a line that is not JSON (already reported)
            const std::string kind = a ? a->value("answer", "") : std::string();
            if (kind == "stop") {
                return in;
            }
            if (!a) {
                // End of input stops; a line that is not JSON (read_answer reported it) is invalid.
                in.invalid = o.loop && std::cin.good();
                in.reported = in.invalid;
                return in;
            }
            std::optional<Secret> text = kind == "label" ? take_secret(*a, "label") : std::nullopt;
            if (!text) {
                if (o.loop) {
                    emit(Json{{"event", "failed"},
                              {"code", "invalid_answer"},
                              {"message", "expected a setup card (label) or stop"}});
                    in.invalid = in.reported = true;
                }
                return in;
            }
            auto l = parse_label_input(text->view());
            if (l) {
                in.label = std::move(*l);
                return in;
            }
            emit(Json{{"event", "failed"}, {"code", "invalid_label"}, {"message", l.error().message()}});
            in.reported = true;
            if (!o.loop) {
                return in;
            }
        }
    }
    for (;;) {
        out(first ? "Scan the setup card, or type ID and code (3F9A2C 12345-67890):  "
                  : "Scan the next setup card, or press Enter to stop:  ");
        auto line = read_secret_line();
        if (!line || line->view().empty()) {
            return in;
        }
        auto l = parse_label_input(line->view());
        if (l) {
            in.label = std::move(*l);
            return in;
        }
        out("  " + l.error().message() + "\n");
    }
}

/// How one job ended, from the batch's point of view.
enum class JobResult : std::uint8_t {
    Online,      // confirmed, receipt saved
    Unconfirmed, // joined, confirmation lost, receipt saved
    NoReceipt,   // joined, but the receipt could not be saved: the handover is incomplete
    Failed,
};

int exit_code(JobResult r) {
    switch (r) {
    case JobResult::Online:
        return kExitOk;
    case JobResult::Unconfirmed:
        return kExitUnconfirmed;
    default:
        return kExitFailed;
    }
}

/// Show one job's outcome and save its receipt.
JobResult report_outcome(const Options& o, const Outcome& result, const std::string& id) {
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
        return JobResult::Failed;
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
        if (!saved) {
            j["receipt_error"] = saved.error().message();
        }
        emit(std::move(j));
    } else {
        if (result.confirmed) {
            out("\n✔ Teton-" + id + " is online on " + body.ssid + ", IP " + body.ip.value_or("?") + ".\n");
        } else {
            out("\n✔ Teton-" + id + " joined " + body.ssid + " (IP " + body.ip.value_or("?") +
                "). Its confirmation was lost, but it stopped advertising, so it most likely finished setup.\n");
        }
        out(saved ? "  Receipt saved: " + saved->string() + "\n"
                  : "  ✘ Could not save the receipt: " + saved.error().message() +
                        "\n    The compute is online, but there is no receipt to prove it.\n");
    }
    if (!saved) {
        return JobResult::NoReceipt;
    }
    return result.confirmed ? JobResult::Online : JobResult::Unconfirmed;
}

/// The job for one label, with the network given by the options (if any).
Job make_job(const Options& o, Label label) {
    return Job{
        .label = std::move(label), .ssid = o.ssid, .security = o.security, .country = o.country, .hidden = o.hidden};
}

int run_jobs(const Options& o) {
    auto anchor = load_anchor(o.ca);
    if (!anchor) {
        err("keymaker: trust anchor " + o.ca.string() + ": " + anchor.error().message() + "\n");
        return kExitUsage;
    }
    if (!o.json) {
        out("keymaker: Wi-Fi setup for Teton computes\n");
    }
    auto radio = make_radio(o);
    if (!radio) {
        report_error(o.json, "no_radio", radio.error().message());
        return kExitFailed;
    }
    Engine engine(**radio, std::move(*anchor));

    int online = 0;
    int unconfirmed = 0;
    int no_receipt = 0;
    int failed = 0;
    bool invalid_input = false;
    for (bool first = true;; first = false) {
        LabelInput in = next_label(o, first);
        if (!in.label) {
            if (o.loop) {
                invalid_input = in.invalid; // a bad answer ends the batch as a failure, not as "stop"
                break;
            }
            if (o.json && !in.reported) {
                emit(Json{{"event", "failed"}, {"code", "cancelled"}, {"message", "Cancelled."}});
            }
            return kExitFailed;
        }
        const Job job = make_job(o, std::move(*in.label));
        const std::string id = job.label.device_id;
        WizardUi wizard;
        JsonUi json_ui;
        wizard.device_id = id;
        json_ui.device_id = id;
        Ui& ui = o.json ? static_cast<Ui&>(json_ui) : static_cast<Ui&>(wizard);
        const JobResult r = report_outcome(o, engine.run(job, ui), id);
        if (!o.loop) {
            return exit_code(r);
        }
        switch (r) {
        case JobResult::Online:
            ++online;
            break;
        case JobResult::Unconfirmed:
            ++unconfirmed;
            break;
        case JobResult::NoReceipt:
            ++no_receipt;
            break;
        case JobResult::Failed:
            ++failed;
            break;
        }
    }
    if (o.json) {
        emit(Json{{"event", "summary"},
                  {"online", online},
                  {"unconfirmed", unconfirmed},
                  {"no_receipt", no_receipt},
                  {"failed", failed}});
    } else {
        out("Done: " + std::to_string(online) + " online, " + std::to_string(unconfirmed) +
            " joined without confirmation, " + std::to_string(failed) + " failed" +
            (no_receipt > 0 ? ", " + std::to_string(no_receipt) + " online without a saved receipt" : "") + ".\n");
    }
    if (invalid_input || failed > 0 || no_receipt > 0 || online + unconfirmed == 0) {
        return kExitFailed;
    }
    return unconfirmed > 0 ? kExitUnconfirmed : kExitOk;
}

// ----------------------------------------------------------------- receipts (CONFIGURATOR §9.3, §9.4)

struct ReceiptOptions {
    fs::path receipts = default_receipts_dir();
    fs::path ca = default_ca();
    bool json = false;
    std::optional<fs::path> out;
};

/// Shared parsing for verify-receipts (allow_out false) and export-csv (allow_json false).
std::optional<ReceiptOptions> parse_receipt_options(std::span<char*> args, bool allow_json, bool allow_out) {
    ReceiptOptions r;
    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string_view a(args[i]);
        const auto value = [&] -> std::optional<std::string> {
            return i + 1 < args.size() ? std::optional<std::string>(args[++i]) : std::nullopt;
        };
        if (a == "--receipts" || a == "--ca") {
            auto v = value();
            if (!v) {
                err("keymaker: " + std::string(a) + " needs a value\n");
                return std::nullopt;
            }
            (a == "--ca" ? r.ca : r.receipts) = *v;
        } else if (a == "--json" && allow_json) {
            r.json = true;
        } else if (a == "--out" && allow_out) {
            auto v = value();
            if (!v) {
                return std::nullopt;
            }
            r.out = *v;
        } else {
            err("keymaker: unknown option " + std::string(a) + "\n");
            return std::nullopt;
        }
    }
    return r;
}

Result<std::vector<ReceiptCheck>> load_and_check(const ReceiptOptions& r) {
    auto anchor = load_anchor(r.ca);
    if (!anchor) {
        return fail(ErrorKind::Io, "trust anchor " + r.ca.string() + ": " + anchor.error().message());
    }
    return check_receipts(*anchor, r.receipts);
}

int verify_receipts(std::span<char*> args) {
    const auto r = parse_receipt_options(args, true, false);
    if (!r) {
        err("usage: keymaker verify-receipts [--receipts DIR] [--ca FILE] [--json]\n");
        return kExitUsage;
    }
    auto checks = load_and_check(*r);
    if (!checks) {
        err("keymaker: " + checks.error().message() + "\n");
        return kExitFailed;
    }
    std::size_t bad = 0;
    for (const ReceiptCheck& c : *checks) {
        bad += c.verified ? 0 : 1;
        const ResultBody empty;
        const ResultBody& b = c.body ? *c.body : empty;
        if (r->json) {
            Json j{{"event", "receipt"}, {"file", c.file}, {"ok", c.verified}};
            j["device_id"] = b.device_id;
            j["ssid"] = b.ssid;
            j["ip"] = b.ip.value_or("");
            j["received_at"] = c.received_at != 0 ? iso8601_utc(c.received_at) : std::string();
            if (!c.verified) {
                j["error"] = c.problem;
            }
            emit(std::move(j));
        } else if (c.verified) {
            // Receipts may come from anywhere: nothing from them reaches the terminal unescaped.
            out("ok    Teton-" + terminal_safe(b.device_id) + "  " + terminal_safe(b.ssid) + "  " +
                terminal_safe(b.ip.value_or("?")) + "  " + iso8601_utc(c.received_at) + "  " + terminal_safe(c.file) +
                "\n");
        } else {
            out("FAIL  " + terminal_safe(c.file) + ": " + terminal_safe(c.problem) + "\n");
        }
    }
    if (r->json) {
        emit(Json{{"event", "summary"}, {"checked", checks->size()}, {"failed", bad}});
    } else if (checks->empty()) {
        out("No receipts in " + terminal_safe(r->receipts.string()) + ".\n");
    } else if (bad == 0) {
        out("All " + std::to_string(checks->size()) + " receipts verified.\n");
    } else {
        out(std::to_string(bad) + " of " + std::to_string(checks->size()) + " receipts failed.\n");
    }
    return bad == 0 && !checks->empty() ? kExitOk : kExitFailed;
}

int export_csv(std::span<char*> args) {
    const auto r = parse_receipt_options(args, false, true);
    if (!r) {
        err("usage: keymaker export-csv [--receipts DIR] [--ca FILE] [--out FILE]\n");
        return kExitUsage;
    }
    auto checks = load_and_check(*r);
    if (!checks) {
        err("keymaker: " + checks.error().message() + "\n");
        return kExitFailed;
    }
    std::string csv(csv_header());
    std::size_t bad = 0;
    for (const ReceiptCheck& c : *checks) {
        csv += csv_row(c);
        bad += c.verified ? 0 : 1;
    }
    if (r->out) {
        if (auto w = write_new_file(*r->out, as_bytes(csv), 0644); !w) {
            err("keymaker: " + w.error().message() + "\n");
            return kExitFailed;
        }
        err(std::to_string(checks->size()) + " receipts (" + std::to_string(bad) + " not verified) written to " +
            r->out->string() + "\n");
    } else {
        out(csv);
    }
    return bad == 0 ? kExitOk : kExitFailed;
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

/// Write one identity directory: what goes onto the compute, the device label
/// (ID only) and the setup card (the code, printed once, R16 / R11).
int write_identity(const factory::Identity& ident, const fs::path& out_dir) {
    const fs::path dir = out_dir / ident.device_id;
    std::error_code ec;
    if (!fs::create_directories(dir, ec) || ec) {
        err("keymaker: " + dir.string() + " already exists or cannot be created\n");
        return kExitFailed;
    }
    fs::permissions(dir, fs::perms::owner_all, ec);
    const Secret qr = ident.setup_card();
    const Secret human(ident.setup_code.formatted()); // named: views below must not outlive it
    const std::string id_line = ident.device_id + "\n";
    const std::string device_label = ident.device_label() + "\nTeton-" + ident.device_id + "\n";
    SecureBytes card;
    for (const std::string_view part : {qr.view(), std::string_view("\n"), human.view(), std::string_view("\n")}) {
        card.insert(card.end(), part.begin(), part.end());
    }
    std::vector<std::tuple<const char*, ByteView, unsigned>> files{{"device-id", as_bytes(id_line), 0600},
                                                                   {"device.crt", as_bytes(ident.cert_pem), 0644},
                                                                   {"verifier.json", ident.verifier_json, 0600},
                                                                   {"device-label.txt", as_bytes(device_label), 0644},
                                                                   {"setup-card.txt", card, 0600}};
    if (!ident.key_pem.empty()) {
        files.emplace_back("device.key", ident.key_pem, 0600);
    }
    for (const auto& [name, data, mode] : files) {
        if (auto w = compute::atomic_write(dir / name, data, mode); !w) {
            err("keymaker: " + w.error().message() + "\n");
            return kExitFailed;
        }
    }
    const std::string copy = ident.key_pem.empty() ? "device-id, device.crt and verifier.json" // R18: key stays put
                                                   : "device-id, device.crt, device.key and verifier.json";
    out("Teton-" + ident.device_id + ": identity written to " + dir.string() + "\n" + "  Copy " + copy +
        " to the compute's\n"
        "  /var/lib/keymaker/identity/ (owner keymaker, mode 0600). Print device-label.txt onto the label\n"
        "  that stays on the compute (ID only) and setup-card.txt onto the removable setup card that ships\n"
        "  with it (PROTOCOL §10). Keymaker keeps no copy of the code: delete " +
        dir.string() + " from this station\n  once both are printed.\n");
    return kExitOk;
}

int factory_personalize(std::span<char*> args) {
    std::optional<fs::path> ca_cert;
    std::optional<fs::path> ca_key;
    std::optional<std::string> device_id;
    std::optional<fs::path> counter;
    std::optional<fs::path> csr;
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
        } else if (a == "--csr") {
            csr = value();
        } else if (a == "--out") {
            auto v = value();
            if (!v) {
                err("keymaker factory personalize: --out needs a directory\n");
                return kExitUsage;
            }
            out_dir = *v;
        } else if (a == "--validity-days") {
            const auto v = value().value_or("");
            const char* last = std::to_address(v.cend());
            const auto [end, ec] = std::from_chars(v.data(), last, days);
            if (ec != std::errc{} || end != last || days == 0 || days > 36500) {
                err("keymaker factory personalize: --validity-days needs a number of days, 1 to 36500\n");
                return kExitUsage;
            }
        } else {
            err("keymaker factory personalize: unknown option " + std::string(a) + "\n");
            return kExitUsage;
        }
    }
    const int sources = int{device_id.has_value()} + int{counter.has_value()} + int{csr.has_value()};
    if (!ca_cert || !ca_key || sources != 1) {
        err("usage: keymaker factory personalize --ca-cert FILE --ca-key FILE\n"
            "                                    (--csr FILE | --device-id ID | --counter FILE)\n"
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
    if (csr) {
        // R18: the compute made its own key (keymaker-compute enroll); only its request is here.
        auto request = read_text(*csr);
        if (!request) {
            err("keymaker: cannot read " + csr->string() + "\n");
            return kExitFailed;
        }
        auto ident = factory::personalize_request(*ca, *request, unix_now(), days);
        if (!ident) {
            err("keymaker: " + ident.error().message() + "\n");
            return kExitFailed;
        }
        return write_identity(*ident, out_dir);
    }
    if (counter) {
        auto id = allocate_id(*counter);
        if (!id) {
            err("keymaker: " + id.error().message() + "\n");
            return kExitFailed;
        }
        device_id = *id;
    }
    if (!device_id) {
        return kExitUsage; // unreachable: exactly one of --csr, --device-id, --counter was given
    }
    auto ident = factory::personalize(*ca, *device_id, unix_now(), days);
    if (!ident) {
        err("keymaker: " + ident.error().message() + "\n");
        return kExitFailed;
    }
    return write_identity(*ident, out_dir);
}

// ----------------------------------------------------------------- arguments

constexpr std::string_view kUsage =
    "usage: keymaker [--json] [--loop] [--ssid SSID] [--security wpa2|wpa3|wpa2/wpa3|open] [--country CC]\n"
    "                [--hidden] [--receipts DIR] [--ca FILE] [--adapter hciN] [--sim PORT ...]\n"
    "       keymaker verify-receipts [--receipts DIR] [--ca FILE] [--json]\n"
    "       keymaker export-csv [--receipts DIR] [--ca FILE] [--out FILE]\n"
    "       keymaker factory personalize --ca-cert FILE --ca-key FILE (--csr FILE | --device-id ID | --counter FILE)\n"
    "                                    [--out DIR] [--validity-days N]\n"
    "       keymaker --version\n"
    "The setup card and the Wi-Fi password are typed (or sent on stdin with --json), never given as arguments.\n"
    "Exit: 0 online, 1 failed, 2 usage, 3 joined but not confirmed.\n";

/// Subcommands: `factory personalize`, `verify-receipts`, `export-csv`.
std::optional<int> run_subcommand(std::span<char*> args) {
    const auto word = [&](std::size_t i) { return i < args.size() ? std::string_view(args[i]) : std::string_view(); };
    if (word(1) == "factory" && word(2) == "personalize") {
        return factory_personalize(args.subspan(3));
    }
    if (word(1) == "verify-receipts") {
        return verify_receipts(args.subspan(2));
    }
    if (word(1) == "export-csv") {
        return export_csv(args.subspan(2));
    }
    return std::nullopt;
}

/// Options that take a plain text value; a missing value is a usage error,
/// never the default (see main_impl).
constexpr std::array<std::string_view, 5> kTextOptions{"--ssid", "--country", "--receipts", "--ca", "--adapter"};

void set_text_option(Options& o, std::string_view name, std::string value) {
    if (name == "--ssid") {
        o.ssid = std::move(value);
    } else if (name == "--country") {
        o.country = std::move(value);
    } else if (name == "--receipts") {
        o.receipts = value;
    } else if (name == "--ca") {
        o.ca = value;
    } else {
        o.adapter = std::move(value);
    }
}

int main_impl(std::span<char*> args) {
    if (auto sub = run_subcommand(args)) {
        return *sub;
    }
    Options o;
    for (std::size_t i = 1; i < args.size(); ++i) {
        const std::string_view a(args[i]);
        const auto value = [&] -> std::optional<std::string> {
            return i + 1 < args.size() ? std::optional<std::string>(args[++i]) : std::nullopt;
        };
        if (a == "--json") {
            o.json = true;
        } else if (a == "--loop") {
            o.loop = true;
        } else if (std::ranges::find(kTextOptions, a) != kTextOptions.end()) {
            auto v = value();
            if (!v) {
                err("keymaker: " + std::string(a) + " needs a value\n" + std::string(kUsage));
                return kExitUsage;
            }
            set_text_option(o, a, std::move(*v));
        } else if (a == "--security") {
            const auto v = value();
            o.security = v ? security_from_string(*v) : std::nullopt;
            if (!o.security) {
                err("keymaker: --security must be wpa2, wpa3, wpa2/wpa3 or open\n");
                return kExitUsage;
            }
        } else if (a == "--hidden") {
            o.hidden = true;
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
    return run_jobs(o);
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
