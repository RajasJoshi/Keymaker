// Files the compute agent keeps (docs/COMPUTE.md §7): the attempt counter,
// the lifecycle state, and the factory identity. POSIX I/O only, no GLib.
#pragma once

#include "keymaker/bytes.hpp"
#include "keymaker/compute/state.hpp"
#include "keymaker/device.hpp"
#include "keymaker/error.hpp"

#include <filesystem>
#include <memory>
#include <optional>
#include <string>

namespace keymaker::compute {

/// Replace `path` atomically and durably: write a new `path.tmp` (mode `mode`;
/// an existing one is removed, never written to), fsync it, rename it over
/// `path`, fsync the directory. A crash at any point leaves either the old or
/// the new content, never a mix.
keymaker::Status atomic_write(const std::filesystem::path& path, ByteView data, unsigned mode = 0600);

/// Read a whole (small) file. nullopt if it does not exist. At most `max_size` bytes.
Result<std::optional<Bytes>> read_file(const std::filesystem::path& path,
                                       std::size_t max_size = std::size_t{64} * 1024);
/// The same into wiped memory, for key material.
Result<std::optional<SecureBytes>> read_secret_file(const std::filesystem::path& path,
                                                    std::size_t max_size = std::size_t{64} * 1024);

/// /var/lib/keymaker/attempts.json: {"v":1,"failures":…,"locked_until":…,"last_seen":…}.
/// Missing file: a fresh counter. Damaged file: an error, so the session fails closed.
class FileAttemptStore final : public device::AttemptStore {
  public:
    explicit FileAttemptStore(std::filesystem::path path) : path_(std::move(path)) {}
    Result<device::AttemptState> load() override;
    keymaker::Status save(const device::AttemptState& state) override;

  private:
    std::filesystem::path path_;
};

/// /var/lib/keymaker/state.json: {"v":1,"state":…,"connection_uuid":…,"country":…,"last_result":{…}}.
class FileStateStore final : public StateStore {
  public:
    explicit FileStateStore(std::filesystem::path path) : path_(std::move(path)) {}
    Result<PersistentState> load() override;
    keymaker::Status save(const PersistentState& state) override;

  private:
    std::filesystem::path path_;
};

/// Load the factory identity from `dir` (/var/lib/keymaker/identity):
/// device-id, device.crt, verifier.json {"v":1,"w0":hex,"L":hex}, and the key:
/// device.key (PKCS#8 PEM), or, when there is no key file, device.key.uri, an
/// OpenSSL store URI for a key held in a TPM or token (COMPUTE.md §7.1, R5).
Result<std::shared_ptr<const device::DeviceIdentity>> load_identity(const std::filesystem::path& dir);

/// R18 (SECURITY_MODEL §11): give this compute its own key before the
/// factory signs it. With no `key_uri`, generates a P-256 key into
/// dir/device.key (0600); with one, uses that key (a TPM handle or pkcs11:
/// URI) and records it in dir/device.key.uri. Writes dir/device-id and returns
/// the certificate request (PEM) to send to the factory. Refuses a directory
/// that already holds a key or an ID: an identity is never replaced silently.
Result<std::string> enroll(const std::filesystem::path& dir, std::string_view device_id,
                           const std::optional<std::string>& key_uri);

/// The status file for the compute application (/run/keymaker/state.json,
/// ARCHITECTURE §3.2), as JSON bytes.
Bytes status_json(LifecycleState state, std::string_view device_id, bool session_active, bool setup_window_open,
                  const std::optional<ResultBody>& last_result);

} // namespace keymaker::compute
