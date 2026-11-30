#include "keymaker/compute/files.hpp"

#include "keymaker/constants.hpp"
#include "keymaker/crypto.hpp"
#include "keymaker/factory.hpp"
#include "keymaker/spake2plus.hpp"

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <nlohmann/json.hpp>
#include <span>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

namespace keymaker::compute {

namespace {

using Json = nlohmann::json;

std::string errno_text(std::string_view what, const std::filesystem::path& p) {
    return std::string(what) + " " + p.string() + ": " + std::strerror(errno); // NOLINT(concurrency-mt-unsafe)
}

/// Owns a file descriptor (closed exactly once).
class FileDesc {
  public:
    explicit FileDesc(int fd) noexcept : fd_(fd) {}
    FileDesc(const FileDesc&) = delete;
    FileDesc& operator=(const FileDesc&) = delete;
    FileDesc(FileDesc&&) = delete;
    FileDesc& operator=(FileDesc&&) = delete;
    ~FileDesc() {
        if (fd_ >= 0) {
            (void)::close(fd_);
        }
    }
    [[nodiscard]] int get() const noexcept { return fd_; }
    [[nodiscard]] bool valid() const noexcept { return fd_ >= 0; }
    /// Close now and report the result (a failed close can mean lost data).
    int close() noexcept {
        const int r = ::close(fd_);
        fd_ = -1;
        return r;
    }

  private:
    int fd_;
};

// POSIX defines the O_* flags as int, so combining them is signed bitwise by
// definition (NOLINT below). open() is variadic in C; the mode argument is
// only read with O_CREAT.
int open_file(const std::filesystem::path& p, int flags, unsigned mode = 0) {
    const int all = flags | O_CLOEXEC | O_NOFOLLOW;           // NOLINT(bugprone-signed-bitwise,hicpp-signed-bitwise)
    return ::open(p.c_str(), all, static_cast<mode_t>(mode)); // NOLINT(cppcoreguidelines-pro-type-vararg)
}

keymaker::Status write_all(int fd, ByteView data, const std::filesystem::path& p) {
    while (!data.empty()) {
        const ssize_t n = ::write(fd, data.data(), data.size());
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return fail(ErrorKind::Io, errno_text("write", p));
        }
        data = data.subspan(static_cast<std::size_t>(n));
    }
    return {};
}

keymaker::Status fsync_dir(const std::filesystem::path& dir) {
    const std::filesystem::path d = dir.empty() ? std::filesystem::path(".") : dir;
    const FileDesc fd(open_file(d, O_RDONLY | O_DIRECTORY));
    if (!fd.valid() || ::fsync(fd.get()) != 0) {
        return fail(ErrorKind::Io, errno_text("fsync directory", d));
    }
    return {};
}

/// Read a whole file into `Buf` (Bytes or SecureBytes).
template <class Buf>
Result<std::optional<Buf>> read_into(const std::filesystem::path& p, std::size_t max_size, bool require_private) {
    const FileDesc fd(open_file(p, O_RDONLY));
    if (!fd.valid()) {
        if (errno == ENOENT) {
            return std::optional<Buf>{};
        }
        return fail(ErrorKind::Io, errno_text("open", p));
    }
    struct stat st{};
    if (::fstat(fd.get(), &st) != 0) {
        return fail(ErrorKind::Io, errno_text("stat", p));
    }
    if (!S_ISREG(st.st_mode)) {
        return fail(ErrorKind::Io, p.string() + ": not a regular file");
    }
    if (require_private && (st.st_mode & 077U) != 0U) {
        return fail(ErrorKind::Io, p.string() + ": must not be readable by group or others (mode 0600)");
    }
    Buf buf(max_size + 1);
    std::size_t got = 0;
    for (;;) {
        const std::span<std::uint8_t> rest = std::span<std::uint8_t>(buf).subspan(got);
        if (rest.empty()) {
            return fail(ErrorKind::Io, p.string() + ": larger than " + std::to_string(max_size) + " bytes");
        }
        const ssize_t n = ::read(fd.get(), rest.data(), rest.size());
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return fail(ErrorKind::Io, errno_text("read", p));
        }
        if (n == 0) {
            break;
        }
        got += static_cast<std::size_t>(n);
    }
    buf.resize(got);
    return std::optional<Buf>(std::move(buf));
}

std::optional<std::uint64_t> get_uint(const Json& j, const char* key) {
    const auto it = j.find(key);
    if (it == j.end() || !it->is_number_unsigned()) {
        return std::nullopt;
    }
    return it->get<std::uint64_t>();
}

/// Optional string field: nullopt if absent; error if present but not a string.
Result<std::optional<std::string>> get_opt_string(const Json& j, const char* key, const std::filesystem::path& p) {
    const auto it = j.find(key);
    if (it == j.end() || it->is_null()) {
        return std::optional<std::string>{};
    }
    if (!it->is_string()) {
        return fail(ErrorKind::Io, p.string() + ": field '" + key + "' must be a string");
    }
    return std::optional<std::string>(it->get<std::string>());
}

Result<Json> parse_object(ByteView data, const std::filesystem::path& p) {
    Json j = Json::parse(data.begin(), data.end(), nullptr, false);
    if (j.is_discarded() || !j.is_object()) {
        return fail(ErrorKind::Io, p.string() + ": not a JSON object");
    }
    if (get_uint(j, "v") != std::optional<std::uint64_t>(1)) {
        return fail(ErrorKind::Io, p.string() + ": unsupported or missing version");
    }
    return j;
}

int hex_value(char c) noexcept {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

/// Decode exactly `len` bytes of hex into `out`.
template <class Buf> bool from_hex(std::string_view hex, std::size_t len, Buf& out) {
    if (hex.size() != 2 * len) {
        return false;
    }
    out.assign(len, 0);
    for (std::size_t i = 0; i < len; ++i) {
        const int hi = hex_value(hex[2 * i]);
        const int lo = hex_value(hex[(2 * i) + 1]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out[i] = static_cast<std::uint8_t>((static_cast<unsigned>(hi) << 4U) | static_cast<unsigned>(lo));
    }
    return true;
}

std::string_view trim(std::string_view s) noexcept {
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ' || s.back() == '\t')) {
        s.remove_suffix(1);
    }
    return s;
}

} // namespace

keymaker::Status atomic_write(const std::filesystem::path& path, ByteView data, unsigned mode) {
    std::filesystem::path tmp = path;
    tmp += ".tmp";
    // Never write into a file that is already there: it may be a leftover from
    // a crash, or planted (a hard link, or a file its owner keeps open) by
    // someone who can write to this directory. Remove it, then insist on a new
    // one: if another appears in between, O_EXCL fails and nothing is written.
    if (::unlink(tmp.c_str()) != 0 && errno != ENOENT) {
        return fail(ErrorKind::Io, errno_text("remove", tmp));
    }
    FileDesc fd(
        open_file(tmp, O_WRONLY | O_CREAT | O_EXCL, mode)); // NOLINT(bugprone-signed-bitwise,hicpp-signed-bitwise)
    if (!fd.valid()) {
        return fail(ErrorKind::Io, errno_text("create", tmp));
    }
    // The umask may have removed bits; set exactly what was asked.
    if (::fchmod(fd.get(), static_cast<mode_t>(mode)) != 0) {
        const std::string why = errno_text("chmod", tmp);
        (void)::unlink(tmp.c_str());
        return fail(ErrorKind::Io, why);
    }
    if (auto w = write_all(fd.get(), data, tmp); !w) {
        (void)::unlink(tmp.c_str());
        return w;
    }
    if (::fsync(fd.get()) != 0 || fd.close() != 0) {
        (void)::unlink(tmp.c_str());
        return fail(ErrorKind::Io, errno_text("fsync", tmp));
    }
    if (::rename(tmp.c_str(), path.c_str()) != 0) {
        (void)::unlink(tmp.c_str());
        return fail(ErrorKind::Io, errno_text("rename", path));
    }
    return fsync_dir(path.parent_path());
}

Result<std::optional<Bytes>> read_file(const std::filesystem::path& path, std::size_t max_size) {
    return read_into<Bytes>(path, max_size, false);
}

Result<std::optional<SecureBytes>> read_secret_file(const std::filesystem::path& path, std::size_t max_size) {
    return read_into<SecureBytes>(path, max_size, true);
}

// ----------------------------------------------------------------- attempt counter

Result<device::AttemptState> FileAttemptStore::load() {
    auto data = read_file(path_);
    if (!data) {
        return fail(data.error());
    }
    const std::optional<Bytes>& file = *data;
    if (!file) {
        return device::AttemptState{}; // factory-new
    }
    auto j = parse_object(*file, path_);
    if (!j) {
        return fail(j.error());
    }
    const auto failures = get_uint(*j, "failures");
    const auto locked_until = get_uint(*j, "locked_until");
    const auto last_seen = get_uint(*j, "last_seen");
    if (!failures || !locked_until || !last_seen || *failures > std::numeric_limits<std::uint32_t>::max()) {
        return fail(ErrorKind::Io, path_.string() + ": invalid attempt counter");
    }
    return device::AttemptState{
        .failures = static_cast<std::uint32_t>(*failures), .locked_until = *locked_until, .last_seen = *last_seen};
}

keymaker::Status FileAttemptStore::save(const device::AttemptState& s) {
    Json j;
    j["v"] = 1;
    j["failures"] = s.failures;
    j["locked_until"] = s.locked_until;
    j["last_seen"] = s.last_seen;
    return atomic_write(path_, as_bytes(j.dump()));
}

// ----------------------------------------------------------------- lifecycle state

Result<PersistentState> FileStateStore::load() {
    auto data = read_file(path_);
    if (!data) {
        return fail(data.error());
    }
    const std::optional<Bytes>& file = *data;
    if (!file) {
        return PersistentState{}; // factory-new: unprovisioned
    }
    auto j = parse_object(*file, path_);
    if (!j) {
        return fail(j.error());
    }
    PersistentState st;
    const auto state_it = j->find("state");
    const auto state = (state_it != j->end() && state_it->is_string())
                           ? lifecycle_from_string(state_it->get<std::string>())
                           : std::nullopt;
    if (!state) {
        return fail(ErrorKind::Io, path_.string() + ": invalid state");
    }
    st.state = *state;
    auto uuid = get_opt_string(*j, "connection_uuid", path_);
    auto country = get_opt_string(*j, "country", path_);
    auto pending = get_opt_string(*j, "pending_uuid", path_); // optional: only while a result is pending
    for (const auto* field : {&uuid, &country, &pending}) {
        if (!*field) {
            return fail(field->error());
        }
    }
    st.connection_uuid = std::move(*uuid);
    st.country = std::move(*country);
    st.pending_uuid = std::move(*pending);
    if (const auto it = j->find("last_result"); it != j->end() && !it->is_null()) {
        auto body = ResultBody::from_json(as_bytes(it->dump()));
        if (!body) {
            return fail(ErrorKind::Io, path_.string() + ": invalid last_result");
        }
        st.last_result = std::move(*body);
    }
    return st;
}

keymaker::Status FileStateStore::save(const PersistentState& s) {
    Json j;
    j["v"] = 1;
    j["state"] = std::string(to_string(s.state));
    j["connection_uuid"] = s.connection_uuid ? Json(*s.connection_uuid) : Json(nullptr);
    j["country"] = s.country ? Json(*s.country) : Json(nullptr);
    j["pending_uuid"] = s.pending_uuid ? Json(*s.pending_uuid) : Json(nullptr);
    if (s.last_result) {
        const Bytes body = s.last_result->to_json();
        j["last_result"] = Json::parse(body.begin(), body.end(), nullptr, false);
    } else {
        j["last_result"] = nullptr;
    }
    return atomic_write(path_, as_bytes(j.dump()));
}

// ----------------------------------------------------------------- identity

Result<std::shared_ptr<const device::DeviceIdentity>> load_identity(const std::filesystem::path& dir) {
    const auto missing = [&dir](std::string_view name) {
        return fail(ErrorKind::Io, (dir / name).string() + ": missing (install the device identity first)");
    };
    auto id_file = read_file(dir / "device-id", 64);
    if (!id_file) {
        return fail(id_file.error());
    }
    const std::optional<Bytes>& id_bytes = *id_file;
    if (!id_bytes) {
        return missing("device-id");
    }
    const std::string device_id(trim(as_chars(*id_bytes)));
    if (!is_valid_device_id(device_id)) {
        return fail(ErrorKind::Io, (dir / "device-id").string() + ": not 6 uppercase hex characters");
    }

    auto cert = read_file(dir / "device.crt");
    auto key = read_secret_file(dir / "device.key");
    auto verifier = read_secret_file(dir / "verifier.json");
    if (!cert) {
        return fail(cert.error());
    }
    if (!key) {
        return fail(key.error());
    }
    if (!verifier) {
        return fail(verifier.error());
    }
    // Bind the inner optionals: each is checked before it is used.
    const std::optional<Bytes>& cert_pem = *cert;
    const std::optional<SecureBytes>& key_pem = *key;
    const std::optional<SecureBytes>& verifier_json = *verifier;
    if (!cert_pem) {
        return missing("device.crt");
    }
    std::optional<std::string> key_uri; // R5: a key in a TPM or token instead of a file
    if (!key_pem) {
        auto uri = read_file(dir / "device.key.uri", 4096);
        if (!uri) {
            return fail(uri.error());
        }
        const std::optional<Bytes>& uri_text = *uri;
        if (!uri_text) {
            return missing("device.key (or device.key.uri)");
        }
        key_uri = std::string(trim(as_chars(*uri_text)));
    }
    if (!verifier_json) {
        return missing("verifier.json");
    }

    const std::filesystem::path vpath = dir / "verifier.json";
    auto j = parse_object(*verifier_json, vpath);
    if (!j) {
        return fail(j.error());
    }
    SecureBytes w0;
    Bytes big_l;
    bool ok = false;
    const auto w0_it = j->find("w0");
    const auto l_it = j->find("L");
    if (w0_it != j->end() && w0_it->is_string() && l_it != j->end() && l_it->is_string()) {
        auto& w0_hex = w0_it->get_ref<std::string&>();
        ok = from_hex(w0_hex, 32, w0) && from_hex(l_it->get_ref<const std::string&>(), kEpkLen, big_l);
        secure_wipe(w0_hex.data(), w0_hex.size()); // the JSON object's copy of w0
    }
    if (!ok) {
        return fail(ErrorKind::Io, vpath.string() + ": w0 must be 64 and L 130 hex characters");
    }
    auto record = spake2plus::VerifierRecord::from_bytes(w0, big_l);
    if (!record) {
        return fail(ErrorKind::Io, vpath.string() + ": " + record.error().message());
    }
    if (key_uri) {
        auto k = crypto::EcKey::from_store_uri(*key_uri);
        if (!k) {
            return fail(ErrorKind::Io, (dir / "device.key.uri").string() + ": " + k.error().message());
        }
        return device::DeviceIdentity::from_key(device_id, as_chars(*cert_pem), std::move(*k), std::move(*record));
    }
    return device::DeviceIdentity::from_pem(device_id, as_chars(*cert_pem), as_chars(*key_pem), std::move(*record));
}

Result<std::string> enroll(const std::filesystem::path& dir, std::string_view device_id,
                           const std::optional<std::string>& key_uri) {
    if (!is_valid_device_id(device_id)) {
        return fail(ErrorKind::Invalid, "device ID must be 6 uppercase hex characters, like 3F9A2C");
    }
    std::error_code ec;
    for (const char* name : {"device.key", "device.key.uri", "device-id", "device.crt"}) {
        if (std::filesystem::exists(dir / name, ec)) {
            return fail(ErrorKind::Invalid, (dir / name).string() +
                                                " exists: this compute already has an identity; remove it deliberately "
                                                "before enrolling again");
        }
    }
    std::filesystem::create_directories(dir, ec);
    std::filesystem::permissions(dir, std::filesystem::perms::owner_all, ec);
    std::optional<crypto::EcKey> key;
    if (key_uri) {
        auto k = crypto::EcKey::from_store_uri(*key_uri);
        if (!k) {
            return fail(k.error());
        }
        key = std::move(*k);
    } else {
        auto k = crypto::EcKey::generate();
        if (!k) {
            return fail(k.error());
        }
        key = std::move(*k);
    }
    auto csr = factory::certificate_request(*key, device_id);
    if (!csr) {
        return fail(csr.error());
    }
    if (key_uri) {
        const std::string line = *key_uri + "\n";
        if (auto w = atomic_write(dir / "device.key.uri", as_bytes(line), 0600); !w) {
            return fail(w.error());
        }
    } else if (auto w = atomic_write(dir / "device.key", factory::private_key_pem(*key), 0600); !w) {
        return fail(w.error());
    }
    const std::string id_line = std::string(device_id) + "\n";
    if (auto w = atomic_write(dir / "device-id", as_bytes(id_line), 0600); !w) {
        return fail(w.error());
    }
    return std::move(*csr);
}

Bytes status_json(LifecycleState state, std::string_view device_id, bool session_active, bool setup_window_open,
                  const std::optional<ResultBody>& last_result) {
    Json j;
    j["v"] = 1;
    j["state"] = std::string(to_string(state));
    j["device_id"] = std::string(device_id);
    j["session_active"] = session_active;
    j["setup_window_open"] = setup_window_open;
    if (last_result) {
        const Bytes body = last_result->to_json();
        j["last_result"] = Json::parse(body.begin(), body.end(), nullptr, false);
    } else {
        j["last_result"] = nullptr;
    }
    return to_bytes(j.dump());
}

} // namespace keymaker::compute
