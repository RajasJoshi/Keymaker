// Device-certificate verification (PROTOCOL §4.3, demo/pki/README.md).
//
// The chain is one level: device certificate -> pinned Teton CA. Chain
// validity alone is not enough: the profile (not a CA, digitalSignature,
// P-256) and the device id bound into the subject are checked explicitly.
#pragma once

#include "keymaker/bytes.hpp"
#include "keymaker/crypto.hpp"
#include "keymaker/error.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

struct x509_st; // OpenSSL X509, kept out of public headers

namespace keymaker::cert {

/// The pinned CA the configurator trusts, plus a serial-number denylist.
class TrustAnchor {
  public:
    static Result<TrustAnchor> from_pem(std::string_view pem);
    static Result<TrustAnchor> from_der(ByteView der);

    [[nodiscard]] const crypto::EcKey& key() const noexcept { return key_; }
    /// Mark a device certificate serial (hex, any case) as revoked.
    void revoke(std::string_view serial_hex);
    [[nodiscard]] const std::vector<std::string>& denylist() const noexcept { return denylist_; }

  private:
    explicit TrustAnchor(crypto::EcKey key) : key_(std::move(key)) {}
    static Result<TrustAnchor> from_x509(x509_st* x);
    crypto::EcKey key_;
    std::vector<std::string> denylist_; // lowercase hex, no leading zeros
};

/// A device certificate that passed every check.
struct VerifiedDevice {
    std::string device_id;
    crypto::EcKey key;
    std::string serial_hex;
    Bytes cert_der;
};

/// Verify a device certificate (PROTOCOL §4.3 steps 2-5).
///   claimed_id: the device_id the device sent in M2
///   label_id:   the id the technician scanned or typed from the label
///   now_unix:   current time, seconds since the Unix epoch
Result<VerifiedDevice> verify_device_cert(const TrustAnchor& anchor, ByteView der, std::string_view claimed_id,
                                          std::string_view label_id, std::uint64_t now_unix);

} // namespace keymaker::cert
