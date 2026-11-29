#include "keymaker/cli/catalogue.hpp"

#include "keymaker/base64.hpp"

#include <array>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <nlohmann/json.hpp>
#include <unistd.h>
#include <utility>

namespace keymaker::cli {

namespace {

struct Entry {
    std::string_view code;
    std::string_view text;
};

// {id}, {ssid}, {left} and {minutes} are filled in by message().
constexpr std::array kEntries{
    Entry{.code = "not_found",
          .text = "Teton-{id} is not advertising. Check it is powered, in range and not set up yet. A gateway "
                  "accepts setup for 15 minutes after power-on: power-cycle it, or use its setup button."},
    Entry{.code = "connect_failed",
          .text = "Could not connect to Teton-{id} over Bluetooth. Move closer and try again."},
    Entry{.code = "busy", .text = "Teton-{id} is being set up by someone else right now. Wait for them to finish."},
    Entry{.code = "auth_failed", .text = "Wrong setup code{left}. Check the label and scan it again."},
    Entry{.code = "locked_out", .text = "Too many wrong codes. Teton-{id} accepts a new try in {minutes}."},
    Entry{.code = "wrong_device", .text = "This is not the gateway on the label. Check you scanned the right one."},
    Entry{.code = "not_genuine",
          .text = "Teton-{id} could not prove it is a genuine Teton gateway. Do not use it, and report it."},
    Entry{.code = "version", .text = "Teton-{id} uses a different protocol version. Update keymaker."},
    Entry{.code = "link_lost", .text = "The Bluetooth connection to Teton-{id} was lost. Move closer and try again."},
    Entry{.code = "protocol",
          .text = "Teton-{id} answered something unexpected. Try again; if it happens again, report it."},
    Entry{.code = "network_not_found", .text = "Teton-{id} cannot see \"{ssid}\" from where it is mounted."},
    Entry{.code = "wrong_password", .text = "The Wi-Fi password for \"{ssid}\" was rejected."},
    Entry{.code = "invalid_credentials",
          .text = "The Wi-Fi details for \"{ssid}\" are not valid (for example a WPA2 password must "
                  "be 8 to 63 characters)."},
    Entry{.code = "no_ip",
          .text = "Teton-{id} joined \"{ssid}\" but got no IP address. Ask IT to check DHCP for this network."},
    Entry{.code = "timeout",
          .text = "Teton-{id} could not join \"{ssid}\" in time. Check the signal where it is mounted."},
    Entry{.code = "unsupported_security",
          .text = "\"{ssid}\" uses a security type Teton gateways do not support (enterprise or "
                  "WEP)."},
    Entry{.code = "device_error", .text = "Teton-{id} reported an internal error while joining \"{ssid}\". Try again."},
    Entry{.code = "rolled_back",
          .text = "Teton-{id} joined, but the confirmation did not arrive within 5 minutes, so it went back "
                  "to setup. Run keymaker again."},
    Entry{.code = "unconfirmed",
          .text = "Teton-{id} joined, but did not confirm it. It goes back to setup after 5 minutes unless "
                  "keymaker reaches it again: run keymaker again now."},
    Entry{.code = "no_result", .text = "Teton-{id} has no result to confirm."},
    Entry{.code = "cancelled", .text = "Cancelled."},
};

void replace_all(std::string& s, std::string_view from, std::string_view to) {
    for (std::size_t pos = s.find(from); pos != std::string::npos; pos = s.find(from, pos + to.size())) {
        s.replace(pos, from.size(), to);
    }
}

std::string minutes_text(std::uint64_t seconds) {
    if (seconds < 60) {
        return std::to_string(seconds) + (seconds == 1 ? " second" : " seconds");
    }
    const std::uint64_t m = (seconds + 59) / 60;
    return std::to_string(m) + (m == 1 ? " minute" : " minutes");
}

} // namespace

std::string message(const Failure& f, std::string_view device_id) {
    std::string text = "Failed: " + f.code;
    for (const Entry& e : kEntries) {
        if (e.code == f.code) {
            text = std::string(e.text);
            break;
        }
    }
    replace_all(text, "{id}", device_id);
    replace_all(text, "{ssid}", f.ssid.value_or("the network"));
    replace_all(text, "{left}",
                f.attempts_left
                    ? ", " + std::to_string(*f.attempts_left) + (*f.attempts_left == 1 ? " try left" : " tries left")
                    : std::string());
    replace_all(text, "{minutes}", minutes_text(f.retry_after.value_or(30)));
    return text;
}

const std::vector<std::string_view>& catalogue_codes() {
    static const std::vector<std::string_view> codes = [] {
        std::vector<std::string_view> v;
        v.reserve(kEntries.size());
        for (const Entry& e : kEntries) {
            v.push_back(e.code);
        }
        return v;
    }();
    return codes;
}

Bytes receipt_json(const configurator::SignedResult& r, std::uint64_t received_unix) {
    nlohmann::ordered_json j;
    j["v"] = 1;
    j["device_id"] = r.body.device_id;
    j["received_at"] = received_unix;
    j["body"] = base64::encode(r.body_bytes);
    j["sig"] = base64::encode(r.sig_der);
    j["transcript_hash"] = base64::encode(r.transcript_hash);
    j["cert"] = base64::encode(r.cert_der);
    const std::string text = j.dump(2) + "\n";
    return {text.begin(), text.end()};
}

Result<std::filesystem::path> save_receipt(const std::filesystem::path& dir, const configurator::SignedResult& r,
                                           std::uint64_t received_unix) {
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    if (ec) {
        return fail(ErrorKind::Io, "cannot create " + dir.string() + ": " + ec.message());
    }
    std::filesystem::path path = dir / (r.body.device_id + "-" + std::to_string(received_unix) + ".json");
    const Bytes data = receipt_json(r, received_unix);
    // O_EXCL: never overwrite an earlier receipt.
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg): open() takes the mode as a vararg
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0644);
    if (fd < 0) {
        return fail(ErrorKind::Io, "cannot write " + path.string() + ": " + std::strerror(errno)); // NOLINT
    }
    ByteView rest(data);
    while (!rest.empty()) {
        const ssize_t n = ::write(fd, rest.data(), rest.size());
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            (void)::close(fd);
            return fail(ErrorKind::Io, "cannot write " + path.string());
        }
        rest = rest.subspan(static_cast<std::size_t>(n));
    }
    if (::fsync(fd) != 0 || ::close(fd) != 0) {
        return fail(ErrorKind::Io, "cannot write " + path.string());
    }
    return path;
}

} // namespace keymaker::cli
