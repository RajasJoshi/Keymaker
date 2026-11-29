// Factory personalization (PROVISIONING §1.1): one identity per gateway.
//
// The factory station generates each gateway's P-256 key, a certificate for
// Teton-<ID> signed by the Teton CA, a random 10-digit setup code and the
// SPAKE2+ record derived from it (owner's decision 2026-11-29: the factory
// generates all of it). The gateway receives the key, the certificate and the
// record; the code goes only onto the label. The station must delete its copy
// of the key once the identity is on the gateway.
#pragma once

#include "keymaker/bytes.hpp"
#include "keymaker/crypto.hpp"
#include "keymaker/error.hpp"
#include "keymaker/label.hpp"

#include <cstdint>
#include <string>
#include <string_view>

struct x509_st; // OpenSSL X509, kept out of public headers

namespace keymaker::factory {

/// Device IDs are six uppercase hex characters (PROTOCOL §10).
[[nodiscard]] bool valid_device_id(std::string_view id) noexcept;

/// The CA certificate and key that sign device certificates.
class CaSigner {
  public:
    static Result<CaSigner> from_pem(std::string_view cert_pem, std::string_view key_pem);

    CaSigner(const CaSigner&) = delete;
    CaSigner& operator=(const CaSigner&) = delete;
    CaSigner(CaSigner&& other) noexcept;
    CaSigner& operator=(CaSigner&& other) noexcept;
    ~CaSigner();

    [[nodiscard]] x509_st* native_cert() const noexcept { return cert_; }
    [[nodiscard]] const crypto::EcKey& key() const noexcept { return key_; }

  private:
    CaSigner(x509_st* cert, crypto::EcKey key) noexcept : cert_(cert), key_(std::move(key)) {}
    x509_st* cert_ = nullptr;
    crypto::EcKey key_;
};

/// One gateway's identity, as written to its identity directory, plus its
/// setup code for the label. key_pem, verifier_json and setup_code are secret.
struct Identity {
    std::string device_id;
    std::string cert_pem;
    SecureBytes key_pem;       // unencrypted PKCS#8: the gateway's device.key
    SecureBytes verifier_json; // {"v":1,"w0":…,"L":…}: the SPAKE2+ record, never the code
    SetupCode setup_code;

    /// The label text TETON:1;ID=<id>;CODE=<code>; (PROTOCOL §10).
    [[nodiscard]] Secret label_qr() const;
};

/// Generate a complete identity for `device_id`, valid from `now_unix` for
/// `validity_days`. Runs scrypt once (about 0.3 s).
Result<Identity> personalize(const CaSigner& ca, std::string_view device_id, std::uint64_t now_unix,
                             std::uint32_t validity_days = 3650);

} // namespace keymaker::factory
