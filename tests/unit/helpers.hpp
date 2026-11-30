// Shared test helpers.
#pragma once

#include "keymaker/base64.hpp"
#include "keymaker/bytes.hpp"
#include "keymaker/cert.hpp"
#include "keymaker/device.hpp"
#include "keymaker/spake2plus.hpp"

#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <nlohmann/json.hpp>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unistd.h>

namespace keymaker::test {

/// A fresh private directory (mkdtemp), removed with everything in it afterwards.
struct TempDir {
    std::filesystem::path path;
    TempDir() {
        std::string tmpl = (std::filesystem::temp_directory_path() / "keymaker-test-XXXXXX").string();
        path = ::mkdtemp(tmpl.data());
    }
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;
    TempDir(TempDir&&) = delete;
    TempDir& operator=(TempDir&&) = delete;
    ~TempDir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};

/// Inside the vector device certificate's validity (2026-11-26 .. 2036-11-23).
inline constexpr std::uint64_t kNow = 1'800'000'000;
inline constexpr std::string_view kCode = "4821390756";
inline constexpr std::string_view kPsk = "Wing4-Clinical!";
inline constexpr std::string_view kSsid = "StMarys-Devices";

inline std::string source_path(const std::string& rel) {
    return std::string(KEYMAKER_SOURCE_DIR) + "/" + rel;
}

inline std::string read_file(const std::string& rel) {
    std::ifstream in(source_path(rel), std::ios::binary);
    if (!in) {
        throw std::runtime_error("cannot read " + rel);
    }
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

inline Bytes unhex(std::string_view hex) {
    Bytes out;
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2) {
        out.push_back(static_cast<std::uint8_t>(std::stoi(std::string(hex.substr(i, 2)), nullptr, 16)));
    }
    return out;
}

inline Bytes unb64(std::string_view s) {
    return base64::decode(s).value();
}

inline const nlohmann::json& vectors() {
    static const nlohmann::json v = nlohmann::json::parse(read_file("tests/vectors/handshake_v1.json"));
    return v;
}

inline Bytes vbin(const std::string& key) {
    const std::string s = vectors().at(key).get<std::string>();
    if (key.size() > 4 && key.ends_with("_hex")) {
        return unhex(s);
    }
    return unb64(s);
}

inline cert::TrustAnchor anchor() {
    return cert::TrustAnchor::from_pem(read_file("demo/pki/teton-demo-root-ca.crt")).value();
}

/// The SPAKE2+ record the factory would store for `id` with setup code kCode.
/// Cached, because each derivation is a 128 MiB scrypt run. The vector device's
/// record comes straight from the vectors (Vectors.Spake2PlusRegistration checks
/// that deriving it gives the same bytes), so most test processes derive nothing.
inline const spake2plus::VerifierRecord& record_for(const std::string& id) {
    static std::map<std::string, spake2plus::VerifierRecord> cache;
    auto it = cache.find(id);
    if (it == cache.end()) {
        if (id == vectors().at("device_id").get<std::string>() &&
            kCode == vectors().at("setup_code").get<std::string>()) {
            it = cache.emplace(id, spake2plus::VerifierRecord::from_bytes(vbin("w0_hex"), vbin("L_hex")).value()).first;
        } else {
            const auto code = SetupCode::parse(kCode).value();
            it = cache.emplace(id, spake2plus::make_record(spake2plus::derive_secrets(code, id))).first;
        }
    }
    return it->second;
}

inline std::shared_ptr<const device::DeviceIdentity> identity(const std::string& id, const std::string& cert,
                                                              const std::string& key) {
    return device::DeviceIdentity::from_pem(id, read_file(cert), read_file(key), record_for(id)).value();
}

/// An attacker's device: a copied certificate with a key that does not belong
/// to it. Built field by field, because DeviceIdentity::from_pem (rightly)
/// refuses the mismatch; the attacker's own software would not check.
inline std::shared_ptr<const device::DeviceIdentity> forged_identity(const std::string& id, const std::string& cert,
                                                                     const std::string& key) {
    std::string pem = read_file(cert);
    std::string body;
    std::istringstream lines(pem);
    for (std::string line; std::getline(lines, line);) {
        if (!line.starts_with("-----")) {
            body += line;
        }
    }
    return std::make_shared<const device::DeviceIdentity>(
        device::DeviceIdentity{.device_id = id,
                               .cert_der = base64::decode(body).value(),
                               .signing_key = crypto::EcKey::from_pkcs8_pem(read_file(key)).value(),
                               .verifier = record_for(id)});
}

inline std::shared_ptr<const device::DeviceIdentity> genuine() {
    return identity("3F9A2C", "tests/vectors/vector-device.crt", "tests/vectors/vector-device.key");
}

inline bool contains(ByteView hay, std::string_view needle) {
    const std::string_view h = as_chars(hay);
    return h.find(needle) != std::string_view::npos;
}

} // namespace keymaker::test
