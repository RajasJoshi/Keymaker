#include "keymaker/cli/receipts.hpp"

#include "keymaker/base64.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio> // renameat2, RENAME_NOREPLACE (glibc >= 2.28)
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <map>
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

fs::path dir_of(const fs::path& p) {
    return p.has_parent_path() ? p.parent_path() : fs::path(".");
}

/// Write `data` to a new hidden temporary file next to `final_path` (O_EXCL,
/// O_NOFOLLOW), fsync and close it. The ".tmp" extension keeps it out of
/// receipt audits; it is removed again on every failure.
Result<fs::path> write_temp(const fs::path& final_path, ByteView data, unsigned mode) {
    for (int attempt = 0; attempt < 100; ++attempt) {
        fs::path tmp = dir_of(final_path) / ("." + final_path.filename().string() + "." + std::to_string(::getpid()) +
                                             "-" + std::to_string(attempt) + ".tmp");
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg): open() takes the mode as a vararg
        const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, mode);
        if (fd < 0 && errno == EEXIST) {
            continue; // a stale temporary file from a crashed run
        }
        if (fd < 0) {
            return fail(ErrorKind::Io, "cannot write " + final_path.string() + ": " + errno_text());
        }
        bool ok = true;
        ByteView rest(data);
        while (ok && !rest.empty()) {
            const ssize_t n = ::write(fd, rest.data(), rest.size());
            if (n < 0 && errno == EINTR) {
                continue;
            }
            if (n <= 0) {
                ok = false;
            } else {
                rest = rest.subspan(static_cast<std::size_t>(n));
            }
        }
        ok = ok && ::fsync(fd) == 0;
        ok = ::close(fd) == 0 && ok; // closed on every path
        if (!ok) {
            (void)::unlink(tmp.c_str());
            return fail(ErrorKind::Io, "cannot write " + final_path.string());
        }
        return tmp;
    }
    return fail(ErrorKind::Io, "cannot create a temporary file for " + final_path.string());
}

/// Give a finished temporary file its final name, never replacing an existing
/// file: renameat2(RENAME_NOREPLACE), or link() + unlink() on file systems
/// without it. Returns 0, or the errno (EEXIST when the name is taken).
int publish(const fs::path& tmp, const fs::path& final_path) {
    if (::renameat2(AT_FDCWD, tmp.c_str(), AT_FDCWD, final_path.c_str(), RENAME_NOREPLACE) == 0) {
        return 0;
    }
    if (errno != EINVAL && errno != ENOSYS && errno != EOPNOTSUPP) {
        return errno;
    }
    if (::link(tmp.c_str(), final_path.c_str()) != 0) {
        return errno;
    }
    (void)::unlink(tmp.c_str());
    return 0;
}

/// fsync the directory, so a new name survives a power cut right after we
/// reported the file saved.
Status sync_dir(const fs::path& dir) {
    const int fd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC); // NOLINT(cppcoreguidelines-pro-type-vararg)
    if (fd < 0) {
        return fail(ErrorKind::Io, "cannot sync " + dir.string() + ": " + errno_text());
    }
    // EINVAL: file systems that cannot sync a directory (they have nothing to sync).
    const bool ok = ::fsync(fd) == 0 || errno == EINVAL;
    (void)::close(fd);
    return ok ? Status{} : fail(ErrorKind::Io, "cannot sync " + dir.string());
}

} // namespace

// ----------------------------------------------------------------- files

Status write_new_file(const fs::path& path, ByteView data, unsigned mode) {
    // Written completely to a temporary file first, so a reader (an audit
    // running meanwhile) never sees a half-written file under the final name.
    auto tmp = write_temp(path, data, mode);
    if (!tmp) {
        return fail(tmp.error());
    }
    if (const int e = publish(*tmp, path); e != 0) {
        (void)::unlink(tmp->c_str());
        return fail(ErrorKind::Io, "cannot write " + path.string() + ": " +
                                       std::strerror(e)); // NOLINT(concurrency-mt-unsafe): single-threaded
    }
    return sync_dir(dir_of(path));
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
    auto tmp = write_temp(dir / (r.body.device_id + ".json"), receipt_json(r, received_unix), 0644);
    if (!tmp) {
        return fail(tmp.error());
    }
    // <ID>-<time>.json, or <ID>-<time>-2.json ... when that second already has one.
    const std::string stem = r.body.device_id + "-" + std::to_string(received_unix);
    for (int n = 1; n <= 100; ++n) {
        fs::path path = dir / (stem + (n == 1 ? std::string() : "-" + std::to_string(n)) + ".json");
        const int e = publish(*tmp, path);
        if (e == EEXIST) {
            continue;
        }
        if (e != 0) {
            break;
        }
        if (auto synced = sync_dir(dir); !synced) {
            return fail(synced.error());
        }
        return path;
    }
    (void)::unlink(tmp->c_str());
    return fail(ErrorKind::Io, "cannot write a receipt for " + r.body.device_id + " in " + dir.string());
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
    // A signed result is unique per session: the signature binds its transcript hash.
    c.result_id = r->device_id + ":" + base64::encode(r->transcript_hash);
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
    // A copy of a receipt (any name, even with an edited received_at) is the
    // same signed result: count it once, the first file in name order.
    std::map<std::string, std::string> first_file;
    for (ReceiptCheck& c : out) {
        if (!c.verified) {
            continue;
        }
        if (auto [it, fresh] = first_file.try_emplace(c.result_id, c.file); !fresh) {
            c.verified = false;
            c.problem = "duplicate of " + it->second;
        }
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

std::string terminal_safe(std::string_view text) {
    static constexpr std::string_view kHex = "0123456789ABCDEF";
    std::string out;
    out.reserve(text.size());
    for (std::size_t i = 0; i < text.size(); ++i) {
        const auto b = static_cast<unsigned char>(text[i]);
        const bool c0 = b < 0x20 || b == 0x7F;
        // U+0080..U+009F in UTF-8 (C2 80..C2 9F): C1 controls, e.g. CSI, which terminals obey.
        const bool c1 = b == 0xC2 && i + 1 < text.size() && static_cast<unsigned char>(text[i + 1]) >= 0x80 &&
                        static_cast<unsigned char>(text[i + 1]) <= 0x9F;
        if (!c0 && !c1) {
            out.push_back(text[i]);
            continue;
        }
        const unsigned v = c1 ? static_cast<unsigned char>(text[++i]) : b;
        out += c1 ? "\\u00" : "\\x";
        out.push_back(kHex.at(v >> 4U));
        out.push_back(kHex.at(v & 0xFU));
    }
    return out;
}

std::string csv_field(std::string_view value) {
    // Control characters are written as \xNN first: a handover sheet never
    // needs them, and they could drive a terminal when the CSV goes to stdout.
    const std::string safe = terminal_safe(value);
    std::string v;
    // OWASP CSV injection: a spreadsheet evaluates cells that start with these
    // (tab, CR and LF can no longer appear after terminal_safe; kept as a second line).
    if (!safe.empty() && std::string_view("=+-@\t\r\n").contains(safe.front())) {
        v.push_back('\'');
    }
    v.append(safe);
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
