// Factory personalization (PROVISIONING §1.1): one identity per compute.
//
// Two ways (R18, SECURITY_MODEL §11):
//  * personalize_request(): the compute generated its own key (in its TPM, or
//    a file) and sent only a certificate request; the station signs it. No
//    private key ever reaches the station. The production path.
//  * personalize(): the station generates the key too (the demo's original
//    flow, owner's decision 2026-11-29); it must delete its copy afterwards.
// Either way the station draws the 10-digit setup code, derives the SPAKE2+
// record, and prints the code once on the removable setup card (R16); it
// keeps no copy (R11).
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

/// One compute's identity, as written to its identity directory, plus its
/// setup code for the label. key_pem, verifier_json and setup_code are secret.
struct Identity {
    std::string device_id;
    std::string cert_pem;
    SecureBytes key_pem;       // unencrypted PKCS#8: the compute's device.key
    SecureBytes verifier_json; // {"v":1,"w0":…,"L":…}: the SPAKE2+ record, never the code
    SetupCode setup_code;

    /// The setup card text TETON:1;ID=<id>;CODE=<code>; (PROTOCOL §10).
    [[nodiscard]] Secret setup_card() const;
    /// The device label text TETON:1;ID=<id>; : no code (R16).
    [[nodiscard]] std::string device_label() const;
};

/// The key as an unencrypted PKCS#8 PEM, in wiped memory (a software key).
SecureBytes private_key_pem(const crypto::EcKey& key);

/// A PKCS#10 certificate request for Teton-<device_id>, signed by `key` (which
/// may live in a TPM or token): what `keymaker-compute enroll` sends (R18).
Result<std::string> certificate_request(const crypto::EcKey& key, std::string_view device_id);

/// Generate a complete identity for `device_id`, valid from `now_unix` for
/// `validity_days`. Runs scrypt once (about 0.3 s).
Result<Identity> personalize(const CaSigner& ca, std::string_view device_id, std::uint64_t now_unix,
                             std::uint32_t validity_days = 3650);

/// Sign a compute's certificate request (R18): the request's own signature
/// must verify, its key must be P-256 and its subject must name a valid device
/// ID (serialNumber). The returned identity has an empty key_pem.
Result<Identity> personalize_request(const CaSigner& ca, std::string_view csr_pem, std::uint64_t now_unix,
                                     std::uint32_t validity_days = 3650);

} // namespace keymaker::factory
