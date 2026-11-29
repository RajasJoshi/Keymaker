#include "keymaker/cli/receipts.hpp"

#include "keymaker/base64.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <nlohmann/json.hpp>
#include <unistd.h>

namespace keymaker::cli {

namespace fs = std::filesystem;

namespace {

/// Receipts are a few kilobytes; anything far larger is not one.
constexpr std::size_t kMaxReceipt = std::size_t{64} * 1024;

std::string errno_text() {
    return std::strerror(errno); // NOLINT(concurrency-mt-unsafe): single-threaded program
}

Result<Bytes> b64_field(const nlohmann::json& j, const char* key) {
    const auto it = j.find(key);
    if (it == j.end() || !it->is_string()) {
        return fail(ErrorKind::Protocol, std::string("receipt has no ") + key);
    }
    auto bytes = base64::decode(it->get_ref<const std::string&>());
    if (!bytes) {
        return fail(ErrorKind::Protocol, std::string("receipt field ") + key + " is not base64");
    }
    return bytes;
}

} // namespace

// ----------------------------------------------------------------- files

Status write_new_file(const fs::path& path, ByteView data, unsigned mode) {
    // O_EXCL: never overwrite; O_NOFOLLOW: never write through a planted symlink.
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg): open() takes the mode as a vararg
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, mode);
    if (fd < 0) {
        return fail(ErrorKind::Io, "cannot write " + path.string() + ": " + errno_text());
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
    return {};
}

Result<Bytes> read_small_file(const fs::path& path, std::size_t max_bytes) {
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC); // NOLINT(cppcoreguidelines-pro-type-vararg)
    if (fd < 0) {
        return fail(ErrorKind::Io, "cannot read " + path.string() + ": " + errno_text());
    }
    Bytes out;
    std::array<std::uint8_t, 4096> buf{};
    for (;;) {
        const ssize_t n = ::read(fd, buf.data(), buf.size());
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0) {
            (void)::close(fd);
            return fail(ErrorKind::Io, "cannot read " + path.string());
        }
        if (n == 0) {
            break;
        }
        const ByteView got = ByteView(buf).first(static_cast<std::size_t>(n));
        if (out.size() + got.size() > max_bytes) {
            (void)::close(fd);
            return fail(ErrorKind::Io, path.string() + " is too large");
        }
        out.insert(out.end(), got.begin(), got.end());
    }
    (void)::close(fd);
    return out;
}

// ----------------------------------------------------------------- writing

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

Result<fs::path> save_receipt(const fs::path& dir, const configurator::SignedResult& r, std::uint64_t received_unix) {
    std::error_code ec;
    fs::create_directories(dir, ec);
    if (ec) {
        return fail(ErrorKind::Io, "cannot create " + dir.string() + ": " + ec.message());
    }
    fs::path path = dir / (r.body.device_id + "-" + std::to_string(received_unix) + ".json");
    if (auto w = write_new_file(path, receipt_json(r, received_unix), 0644); !w) {
        return fail(w.error());
    }
    return path;
}

// ----------------------------------------------------------------- reading and verifying

Result<StoredReceipt> parse_receipt(ByteView file) {
    const auto j = nlohmann::json::parse(as_chars(file), nullptr, false);
    if (j.is_discarded() || !j.is_object()) {
        return fail(ErrorKind::Protocol, "receipt is not a JSON object");
    }
    if (!j.contains("v") || !j["v"].is_number_unsigned() || j["v"].get<std::uint64_t>() != 1) {
        return fail(ErrorKind::Version, "receipt version is not 1");
    }
    StoredReceipt r;
    if (!j.contains("device_id") || !j["device_id"].is_string()) {
        return fail(ErrorKind::Protocol, "receipt has no device_id");
    }
    r.device_id = j["device_id"].get<std::string>();
    if (!j.contains("received_at") || !j["received_at"].is_number_unsigned()) {
        return fail(ErrorKind::Protocol, "receipt has no received_at");
    }
    r.received_at = j["received_at"].get<std::uint64_t>();
    auto body = b64_field(j, "body");
    auto sig = b64_field(j, "sig");
    auto th = b64_field(j, "transcript_hash");
    auto cert = b64_field(j, "cert");
    for (const Result<Bytes>* f : {&body, &sig, &th, &cert}) {
        if (!*f) {
            return fail(f->error());
        }
    }
    if (th->size() != r.transcript_hash.size()) {
        return fail(ErrorKind::Protocol, "receipt transcript hash is not 32 bytes");
    }
    std::ranges::copy(*th, r.transcript_hash.begin());
    r.body_bytes = std::move(*body);
    r.sig_der = std::move(*sig);
    r.cert_der = std::move(*cert);
    return r;
}

ReceiptCheck check_receipt(const cert::TrustAnchor& anchor, std::string file, ByteView contents) {
    ReceiptCheck c;
    c.file = std::move(file);
    auto r = parse_receipt(contents);
    if (!r) {
        c.problem = r.error().message();
        return c;
    }
    c.received_at = r->received_at;
    // The certificate is checked at the time the result arrived, not today: a
    // receipt records what happened then (CONFIGURATOR §9.3).
    auto body = configurator::verify_receipt(anchor, r->cert_der, r->transcript_hash, r->body_bytes, r->sig_der,
                                             r->device_id, r->received_at);
    if (!body) {
        c.problem = body.error().message();
        if (auto claimed = ResultBody::from_json(r->body_bytes)) {
            c.body = std::move(*claimed); // shown as what the file claims, marked unverified
        }
        return c;
    }
    if (auto dev = cert::verify_device_cert(anchor, r->cert_der, r->device_id, r->device_id, r->received_at)) {
        c.cert_serial = dev->serial_hex;
    }
    const bool ok = body->ok;
    c.body = std::move(*body);
    if (!ok) {
        c.problem = "the signed result is not a success";
        return c;
    }
    c.verified = true;
    return c;
}

Result<std::vector<ReceiptCheck>> check_receipts(const cert::TrustAnchor& anchor, const fs::path& dir) {
    std::error_code ec;
    std::vector<fs::path> files;
    for (fs::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec)) {
        if (it->path().extension() == ".json" && it->is_regular_file(ec)) {
            files.push_back(it->path());
        }
    }
    if (ec) {
        return fail(ErrorKind::Io, "cannot list " + dir.string() + ": " + ec.message());
    }
    std::ranges::sort(files);
    std::vector<ReceiptCheck> out;
    out.reserve(files.size());
    for (const fs::path& p : files) {
        auto data = read_small_file(p, kMaxReceipt);
        if (!data) {
            ReceiptCheck c;
            c.file = p.filename().string();
            c.problem = data.error().message();
            out.push_back(std::move(c));
            continue;
        }
        out.push_back(check_receipt(anchor, p.filename().string(), *data));
    }
    return out;
}

// ----------------------------------------------------------------- CSV

std::string iso8601_utc(std::uint64_t unix_s) {
    const auto t = static_cast<std::time_t>(unix_s);
    std::tm tm{};
    if (::gmtime_r(&t, &tm) == nullptr) {
        return {};
    }
    std::array<char, 32> buf{};
    const std::size_t n = std::strftime(buf.data(), buf.size(), "%Y-%m-%dT%H:%M:%SZ", &tm);
    return {buf.data(), n};
}

std::string csv_field(std::string_view value) {
    std::string v;
    // OWASP CSV injection: a spreadsheet evaluates cells that start with these.
    if (!value.empty() && std::string_view("=+-@\t\r").contains(value.front())) {
        v.push_back('\'');
    }
    v.append(value);
    if (v.find_first_of(",\"\r\n") == std::string::npos) {
        return v;
    }
    std::string quoted = "\"";
    for (const char ch : v) {
        if (ch == '"') {
            quoted.push_back('"');
        }
        quoted.push_back(ch);
    }
    quoted.push_back('"');
    return quoted;
}

std::string_view csv_header() {
    return "device_id,received_at_utc,verified,problem,ssid,ip,router,router_reachable,boot_id,uptime_s,"
           "cert_serial,file\r\n";
}

std::string csv_row(const ReceiptCheck& c) {
    const ResultBody empty;
    const ResultBody& b = c.body ? *c.body : empty;
    std::string reachable;
    if (b.gateway_reachable) {
        reachable = *b.gateway_reachable ? "yes" : "no";
    }
    const std::array<std::string, 12> fields{
        b.device_id,
        c.received_at != 0 ? iso8601_utc(c.received_at) : std::string(),
        c.verified ? "yes" : "no",
        c.problem,
        b.ssid,
        b.ip.value_or(""),
        b.gateway.value_or(""),
        reachable,
        b.boot_id,
        c.body ? std::to_string(b.uptime_s) : std::string(),
        c.cert_serial,
        c.file,
    };
    std::string row;
    for (std::size_t i = 0; i < fields.size(); ++i) {
        if (i != 0) {
            row.push_back(',');
        }
        row += csv_field(fields.at(i));
    }
    row += "\r\n";
    return row;
}

} // namespace keymaker::cli
