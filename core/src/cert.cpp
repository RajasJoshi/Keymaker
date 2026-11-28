#include "keymaker/cert.hpp"

#include "keymaker/constants.hpp"
#include "ossl.hpp"

#include <algorithm>
#include <cctype>
#include <ctime>
#include <limits>
#include <openssl/asn1.h>
#include <openssl/obj_mac.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <optional>

namespace keymaker::cert {

namespace {

Error bad(std::string m) {
    return Error::certificate(std::move(m));
}

/// Parse DER, requiring that the whole buffer is exactly one certificate.
ossl::X509Ptr parse_der(ByteView der) {
    if (der.empty() || der.size() > static_cast<std::size_t>(std::numeric_limits<long>::max())) {
        return nullptr;
    }
    const unsigned char* p = der.data();
    ossl::X509Ptr x(d2i_X509(nullptr, &p, static_cast<long>(der.size())));
    // Trailing garbage after the certificate is rejected.
    if (!x || p != der.subspan(der.size()).data()) {
        ossl::drain_errors();
        return nullptr;
    }
    return x;
}

std::optional<std::uint64_t> to_unix(const ASN1_TIME* t) {
    std::tm tm{};
    if (t == nullptr || ASN1_TIME_to_tm(t, &tm) != 1) {
        return std::nullopt;
    }
    const std::time_t secs = timegm(&tm);
    if (secs < 0) {
        return std::nullopt;
    }
    return static_cast<std::uint64_t>(secs);
}

/// The single CN in the subject; nullopt if absent, repeated or not UTF-8.
std::optional<std::string> single_common_name(const X509* x) {
    // const: OpenSSL 4 returns const pointers from these getters (3.x accepts const too).
    const X509_NAME* name = X509_get_subject_name(x);
    const int idx = X509_NAME_get_index_by_NID(name, NID_commonName, -1);
    if (idx < 0 || X509_NAME_get_index_by_NID(name, NID_commonName, idx) >= 0) {
        return std::nullopt;
    }
    const ASN1_STRING* data = X509_NAME_ENTRY_get_data(X509_NAME_get_entry(name, idx));
    unsigned char* utf8 = nullptr;
    const int len = ASN1_STRING_to_UTF8(&utf8, data);
    if (len < 0 || utf8 == nullptr) {
        ossl::drain_errors();
        return std::nullopt;
    }
    // C-interop: OpenSSL hands back (pointer, length).
#pragma clang unsafe_buffer_usage begin
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): OpenSSL returns UTF-8 bytes
    std::string cn(reinterpret_cast<const char*>(utf8), static_cast<std::size_t>(len));
#pragma clang unsafe_buffer_usage end
    OPENSSL_free(utf8);
    return cn;
}

std::string serial_hex(const X509* x) {
    const ossl::BnPtr bn(ASN1_INTEGER_to_BN(X509_get0_serialNumber(x), nullptr));
    if (!bn) {
        return {};
    }
    char* hex = BN_bn2hex(bn.get());
    if (hex == nullptr) {
        return {};
    }
    std::string s(hex);
    OPENSSL_free(hex);
    std::ranges::transform(s, s.begin(),
                           [](char c) { return static_cast<char>(std::tolower(static_cast<unsigned char>(c))); });
    return s;
}

std::string normalize_serial(std::string_view s) {
    std::string out(s);
    std::ranges::transform(out, out.begin(),
                           [](char c) { return static_cast<char>(std::tolower(static_cast<unsigned char>(c))); });
    const auto pos = out.find_first_not_of('0');
    return pos == std::string::npos ? std::string("0") : out.substr(pos);
}

} // namespace

Result<TrustAnchor> TrustAnchor::from_x509(X509* x) {
    if (x == nullptr) {
        return fail(bad("trust anchor is not a valid X.509 certificate"));
    }
    if (X509_check_ca(x) == 0) {
        return fail(bad("trust anchor is not a CA certificate"));
    }
    const ossl::PkeyPtr pub(X509_get_pubkey(x)); // owned reference; same type on OpenSSL 3 and 4
    auto key = crypto::EcKey::from_native(pub.get());
    if (!key) {
        return fail(bad("trust anchor key is not P-256"));
    }
    return TrustAnchor(std::move(*key));
}

Result<TrustAnchor> TrustAnchor::from_pem(std::string_view pem) {
    if (pem.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        return fail(bad("CA PEM too large"));
    }
    const ossl::BioPtr bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
    const ossl::X509Ptr x(bio ? PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr) : nullptr);
    ossl::drain_errors();
    return from_x509(x.get());
}

void TrustAnchor::revoke(std::string_view serial_hex) {
    denylist_.push_back(normalize_serial(serial_hex));
}

Result<TrustAnchor> TrustAnchor::from_der(ByteView der) {
    const ossl::X509Ptr x = parse_der(der);
    return from_x509(x.get());
}

Result<VerifiedDevice> verify_device_cert(const TrustAnchor& anchor, ByteView der, std::string_view claimed_id,
                                          std::string_view label_id, std::uint64_t now_unix) {
    const ossl::X509Ptr x = parse_der(der);
    if (!x) {
        return fail(bad("not a valid X.509 certificate"));
    }

    // 2. Signed by the pinned CA, currently valid.
    if (X509_get_signature_nid(x.get()) != NID_ecdsa_with_SHA256) {
        return fail(bad("certificate is not signed with ECDSA-SHA256"));
    }
    if (X509_verify(x.get(), anchor.key().native()) != 1) {
        ossl::drain_errors();
        return fail(bad("not issued by the trusted Teton CA"));
    }
    const auto not_before = to_unix(X509_get0_notBefore(x.get()));
    const auto not_after = to_unix(X509_get0_notAfter(x.get()));
    if (!not_before || !not_after) {
        return fail(bad("certificate validity dates are unreadable"));
    }
    if (now_unix < *not_before) {
        return fail(bad("certificate is not valid yet (check this computer's clock)"));
    }
    if (now_unix > *not_after) {
        return fail(bad("certificate has expired"));
    }

    // 3. Device profile.
    const std::uint32_t flags = X509_get_extension_flags(x.get());
    if ((flags & EXFLAG_INVALID) != 0U) {
        return fail(bad("certificate has malformed extensions"));
    }
    // RFC 5280 §4.2: a critical extension the verifier does not understand
    // must make the certificate unusable. OpenSSL sets EXFLAG_CRITICAL for any
    // critical extension it does not support itself.
    if ((flags & EXFLAG_CRITICAL) != 0U) {
        return fail(bad("certificate has an unrecognised critical extension"));
    }
    if ((flags & EXFLAG_BCONS) == 0U) {
        return fail(bad("certificate has no basicConstraints"));
    }
    if ((flags & EXFLAG_CA) != 0U) {
        return fail(bad("certificate is a CA certificate, not a device certificate"));
    }
    if ((flags & EXFLAG_KUSAGE) == 0U || (X509_get_key_usage(x.get()) & KU_DIGITAL_SIGNATURE) == 0U) {
        return fail(bad("certificate does not allow digital signatures"));
    }
    const ossl::PkeyPtr pub(X509_get_pubkey(x.get())); // owned reference; same type on OpenSSL 3 and 4
    auto key = crypto::EcKey::from_native(pub.get());
    if (!key) {
        return fail(bad("public key is not P-256"));
    }

    // 4. Identity: CN binds the id; the id must match the label.
    if (!is_valid_device_id(claimed_id)) {
        return fail(ErrorKind::Protocol, "device id must be 6 uppercase hex characters");
    }
    const std::string expected_cn = std::string(kNamePrefix) + std::string(claimed_id);
    if (single_common_name(x.get()) != expected_cn) {
        return fail(bad("certificate is not issued to " + expected_cn));
    }
    if (claimed_id != label_id) {
        return fail(ErrorKind::WrongDevice, "device id mismatch: label says " + std::string(label_id) +
                                                ", device says " + std::string(claimed_id));
    }

    // 5. Denylist.
    std::string serial = serial_hex(x.get());
    if (std::ranges::find(anchor.denylist(), normalize_serial(serial)) != anchor.denylist().end()) {
        return fail(bad("certificate has been revoked"));
    }

    return VerifiedDevice{.device_id = std::string(claimed_id),
                          .key = std::move(*key),
                          .serial_hex = std::move(serial),
                          .cert_der = Bytes(der.begin(), der.end())};
}

} // namespace keymaker::cert
