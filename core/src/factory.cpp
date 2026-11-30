#include "keymaker/factory.hpp"

#include "keymaker/constants.hpp"
#include "keymaker/spake2plus.hpp"
#include "ossl.hpp"

#include <algorithm>
#include <array>
#include <ctime>
#include <openssl/asn1.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <span>
#include <utility>

namespace keymaker::factory {

namespace {

constexpr std::string_view kHex = "0123456789abcdef";
using NamePtr = std::unique_ptr<X509_NAME, ossl::Deleter<X509_NAME_free>>;

void append_hex(SecureBytes& out, ByteView data) {
    for (const std::uint8_t b : data) {
        out.push_back(static_cast<std::uint8_t>(kHex.at(b >> 4U)));
        out.push_back(static_cast<std::uint8_t>(kHex.at(b & 0x0FU)));
    }
}

void append(SecureBytes& out, std::string_view s) {
    out.insert(out.end(), s.begin(), s.end());
}

/// Everything a memory BIO holds, copied into wiped memory.
SecureBytes bio_contents(BIO* bio) {
    char* data = nullptr;
    const long len = BIO_get_mem_data(bio, &data); // NOLINT(cppcoreguidelines-pro-type-cstyle-cast): OpenSSL macro
    if (len <= 0 || data == nullptr) {
        ossl::fatal("BIO_get_mem_data");
    }
    // C-interop: BIO_get_mem_data returned the pointer and exactly this length.
#pragma clang unsafe_buffer_usage begin
    const std::span<const char> view(data, static_cast<std::size_t>(len));
#pragma clang unsafe_buffer_usage end
    SecureBytes out(view.begin(), view.end());
    return out;
}

/// The single organizationName of the CA subject, or "Teton".
std::string ca_organization(const X509* ca) {
    const X509_NAME* name = X509_get_subject_name(ca);
    const int idx = X509_NAME_get_index_by_NID(name, NID_organizationName, -1);
    if (idx < 0) {
        return "Teton";
    }
    const ASN1_STRING* s = X509_NAME_ENTRY_get_data(X509_NAME_get_entry(name, idx));
    unsigned char* utf8 = nullptr;
    const int n = ASN1_STRING_to_UTF8(&utf8, s);
    if (n <= 0 || utf8 == nullptr) {
        return "Teton";
    }
    // C-interop: ASN1_STRING_to_UTF8 returned exactly n bytes at utf8.
#pragma clang unsafe_buffer_usage begin
    std::string out(reinterpret_cast<const char*>(utf8), static_cast<std::size_t>(n)); // NOLINT
#pragma clang unsafe_buffer_usage end
    OPENSSL_free(utf8);
    return out;
}

void add_name(X509_NAME* name, int nid, const std::string& value) {
    if (X509_NAME_add_entry_by_NID(name, nid, MBSTRING_UTF8,
                                   reinterpret_cast<const unsigned char*>(value.c_str()), // NOLINT
                                   ossl::to_int(value.size()), -1, 0) != 1) {
        ossl::fatal("X509_NAME_add_entry_by_NID");
    }
}

void add_ext(X509* cert, X509V3_CTX* ctx, int nid, const char* value) {
    X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, ctx, nid, value);
    if (ext == nullptr || X509_add_ext(cert, ext, -1) != 1) {
        ossl::fatal("X509_add_ext");
    }
    X509_EXTENSION_free(ext);
}

/// A positive, non-zero 63-bit random serial number.
void set_random_serial(X509* cert) {
    std::array<std::uint8_t, 8> raw{};
    while (raw == std::array<std::uint8_t, 8>{}) { // all zero: draw (again)
        crypto::os_random(raw);
        raw[0] &= 0x7FU;
    }
    const ossl::BnPtr bn(BN_bin2bn(raw.data(), static_cast<int>(raw.size()), nullptr));
    if (!bn || BN_to_ASN1_INTEGER(bn.get(), X509_get_serialNumber(cert)) == nullptr) {
        ossl::fatal("serial number");
    }
}

/// The device certificate profile of demo/pki/README.md, as cert.cpp checks it.
std::string issue_cert(const CaSigner& ca, const crypto::EcKey& device_key, std::string_view device_id,
                       std::uint64_t now_unix, std::uint32_t validity_days) {
    const ossl::X509Ptr cert(X509_new());
    if (!cert || X509_set_version(cert.get(), X509_VERSION_3) != 1) {
        ossl::fatal("X509_new");
    }
    set_random_serial(cert.get());
    if (X509_set_issuer_name(cert.get(), X509_get_subject_name(ca.native_cert())) != 1) {
        ossl::fatal("X509_set_issuer_name");
    }
    // Built separately: OpenSSL 4 returns the certificate's own name as const.
    const NamePtr subject(X509_NAME_new());
    if (!subject) {
        ossl::fatal("X509_NAME_new");
    }
    add_name(subject.get(), NID_organizationName, ca_organization(ca.native_cert()));
    add_name(subject.get(), NID_commonName, std::string(kNamePrefix) + std::string(device_id));
    add_name(subject.get(), NID_serialNumber, std::string(device_id));
    if (X509_set_subject_name(cert.get(), subject.get()) != 1) {
        ossl::fatal("X509_set_subject_name");
    }

    const auto now = static_cast<std::time_t>(now_unix);
    if (ASN1_TIME_set(X509_getm_notBefore(cert.get()), now) == nullptr ||
        ASN1_TIME_adj(X509_getm_notAfter(cert.get()), now, static_cast<int>(validity_days), 0) == nullptr) {
        ossl::fatal("certificate validity");
    }
    if (X509_set_pubkey(cert.get(), device_key.native()) != 1) {
        ossl::fatal("X509_set_pubkey");
    }
    X509V3_CTX ctx{};
    X509V3_set_ctx(&ctx, ca.native_cert(), cert.get(), nullptr, nullptr, 0);
    add_ext(cert.get(), &ctx, NID_basic_constraints, "critical,CA:FALSE");
    add_ext(cert.get(), &ctx, NID_key_usage, "critical,digitalSignature");
    add_ext(cert.get(), &ctx, NID_ext_key_usage, "clientAuth");
    add_ext(cert.get(), &ctx, NID_subject_key_identifier, "hash");
    add_ext(cert.get(), &ctx, NID_authority_key_identifier, "keyid:always");

    const ossl::MdPtr sha256 = ossl::fetch_md("SHA256");
    if (X509_sign(cert.get(), ca.key().native(), sha256.get()) <= 0) {
        ossl::fatal("X509_sign");
    }
    const ossl::BioPtr bio(BIO_new(BIO_s_mem()));
    if (!bio || PEM_write_bio_X509(bio.get(), cert.get()) != 1) {
        ossl::fatal("PEM_write_bio_X509");
    }
    const SecureBytes pem = bio_contents(bio.get());
    return {pem.begin(), pem.end()}; // a certificate is public
}

using ReqPtr = std::unique_ptr<X509_REQ, ossl::Deleter<X509_REQ_free>>;

/// The record and code for a new identity: one scrypt run.
std::pair<SetupCode, SecureBytes> new_code_and_record(std::string_view device_id) {
    SetupCode code = SetupCode::random();
    const spake2plus::VerifierRecord record = spake2plus::make_record(spake2plus::derive_secrets(code, device_id));
    SecureBytes verifier;
    append(verifier, R"({"v":1,"w0":")");
    append_hex(verifier, record.w0.bytes);
    append(verifier, R"(","L":")");
    append_hex(verifier, record.L);
    append(verifier, R"("})");
    return {std::move(code), std::move(verifier)};
}

/// The serialNumber entry of a request's subject, or "".
std::string subject_serial(const X509_REQ* req) {
    const X509_NAME* name = X509_REQ_get_subject_name(req);
    const int idx = X509_NAME_get_index_by_NID(name, NID_serialNumber, -1);
    if (idx < 0) {
        return {};
    }
    const ASN1_STRING* s = X509_NAME_ENTRY_get_data(X509_NAME_get_entry(name, idx));
    unsigned char* utf8 = nullptr;
    const int n = ASN1_STRING_to_UTF8(&utf8, s);
    if (n <= 0 || utf8 == nullptr) {
        ossl::drain_errors();
        return {};
    }
    // C-interop: ASN1_STRING_to_UTF8 returned exactly n bytes at utf8.
#pragma clang unsafe_buffer_usage begin
    std::string out(reinterpret_cast<const char*>(utf8), static_cast<std::size_t>(n)); // NOLINT
#pragma clang unsafe_buffer_usage end
    OPENSSL_free(utf8);
    return out;
}

} // namespace

SecureBytes private_key_pem(const crypto::EcKey& key) {
    // Secure-heap memory BIO: OpenSSL clears it when freed.
    const ossl::BioPtr bio(BIO_new(BIO_s_secmem()));
    if (!bio || PEM_write_bio_PrivateKey(bio.get(), key.native(), nullptr, nullptr, 0, nullptr, nullptr) != 1) {
        ossl::fatal("PEM_write_bio_PrivateKey");
    }
    return bio_contents(bio.get());
}

Result<std::string> certificate_request(const crypto::EcKey& key, std::string_view device_id) {
    if (!valid_device_id(device_id)) {
        return fail(ErrorKind::Invalid, "device ID must be 6 uppercase hex characters, like 3F9A2C");
    }
    const ReqPtr req(X509_REQ_new());
    const NamePtr subject(X509_NAME_new());
    if (!req || !subject || X509_REQ_set_version(req.get(), X509_REQ_VERSION_1) != 1) {
        ossl::fatal("X509_REQ_new");
    }
    add_name(subject.get(), NID_commonName, std::string(kNamePrefix) + std::string(device_id));
    add_name(subject.get(), NID_serialNumber, std::string(device_id));
    if (X509_REQ_set_subject_name(req.get(), subject.get()) != 1 || X509_REQ_set_pubkey(req.get(), key.native()) != 1) {
        ossl::fatal("X509_REQ subject / key");
    }
    const ossl::MdPtr sha256 = ossl::fetch_md("SHA256");
    if (X509_REQ_sign(req.get(), key.native(), sha256.get()) <= 0) {
        ossl::drain_errors(); // a TPM or token key can refuse (locked, wrong PIN)
        return fail(ErrorKind::Invalid, "the device key could not sign the certificate request");
    }
    const ossl::BioPtr bio(BIO_new(BIO_s_mem()));
    if (!bio || PEM_write_bio_X509_REQ(bio.get(), req.get()) != 1) {
        ossl::fatal("PEM_write_bio_X509_REQ");
    }
    const SecureBytes pem = bio_contents(bio.get());
    return std::string(pem.begin(), pem.end()); // a request is public
}

bool valid_device_id(std::string_view id) noexcept {
    if (id.size() != 6) {
        return false;
    }
    return std::ranges::all_of(id, [](char c) { return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F'); });
}

Result<CaSigner> CaSigner::from_pem(std::string_view cert_pem, std::string_view key_pem) {
    const ossl::BioPtr bio(BIO_new_mem_buf(cert_pem.data(), ossl::to_int(cert_pem.size())));
    ossl::X509Ptr cert(bio ? PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr) : nullptr);
    ossl::drain_errors();
    if (!cert) {
        return fail(ErrorKind::Invalid, "CA certificate is not a PEM certificate");
    }
    if (X509_check_ca(cert.get()) == 0) {
        return fail(ErrorKind::Invalid, "the CA certificate is not a CA");
    }
    auto key = crypto::EcKey::from_pkcs8_pem(key_pem);
    if (!key) {
        return fail(ErrorKind::Invalid, "CA key: " + key.error().message());
    }
    // The key must belong to the certificate, or every device cert would fail verification.
    if (X509_check_private_key(cert.get(), key->native()) != 1) {
        ossl::drain_errors();
        return fail(ErrorKind::Invalid, "the CA key does not match the CA certificate");
    }
    return CaSigner(cert.release(), std::move(*key));
}

CaSigner::CaSigner(CaSigner&& other) noexcept
    : cert_(std::exchange(other.cert_, nullptr)), key_(std::move(other.key_)) {}

CaSigner& CaSigner::operator=(CaSigner&& other) noexcept {
    if (this != &other) {
        X509_free(cert_);
        cert_ = std::exchange(other.cert_, nullptr);
        key_ = std::move(other.key_);
    }
    return *this;
}

CaSigner::~CaSigner() {
    X509_free(cert_);
}

std::string Identity::device_label() const {
    return "TETON:1;ID=" + device_id + ";";
}

Secret Identity::setup_card() const {
    SecureBytes out;
    append(out, "TETON:1;ID=");
    append(out, device_id);
    append(out, ";CODE=");
    append(out, setup_code.digits());
    append(out, ";");
    return Secret(as_chars(out));
}

Result<Identity> personalize(const CaSigner& ca, std::string_view device_id, std::uint64_t now_unix,
                             std::uint32_t validity_days) {
    if (!valid_device_id(device_id)) {
        return fail(ErrorKind::Invalid, "device ID must be 6 uppercase hex characters, like 3F9A2C");
    }
    if (validity_days == 0 || validity_days > 36500) {
        return fail(ErrorKind::Invalid, "validity must be 1-36500 days");
    }
    auto key = crypto::EcKey::generate();
    if (!key) {
        return fail(key.error());
    }
    auto [code, verifier] = new_code_and_record(device_id);
    return Identity{.device_id = std::string(device_id),
                    .cert_pem = issue_cert(ca, *key, device_id, now_unix, validity_days),
                    .key_pem = private_key_pem(*key),
                    .verifier_json = std::move(verifier),
                    .setup_code = std::move(code)};
}

Result<Identity> personalize_request(const CaSigner& ca, std::string_view csr_pem, std::uint64_t now_unix,
                                     std::uint32_t validity_days) {
    if (validity_days == 0 || validity_days > 36500) {
        return fail(ErrorKind::Invalid, "validity must be 1-36500 days");
    }
    if (csr_pem.size() > 16384) {
        return fail(ErrorKind::Invalid, "certificate request too large");
    }
    const ossl::BioPtr bio(BIO_new_mem_buf(csr_pem.data(), ossl::to_int(csr_pem.size())));
    const ReqPtr req(bio ? PEM_read_bio_X509_REQ(bio.get(), nullptr, nullptr, nullptr) : nullptr);
    if (!req) {
        ossl::drain_errors();
        return fail(ErrorKind::Invalid, "not a PEM certificate request");
    }
    EVP_PKEY* pub = X509_REQ_get0_pubkey(req.get());
    // Proof of possession: the request is signed by the key it certifies.
    if (pub == nullptr || X509_REQ_verify(req.get(), pub) != 1) {
        ossl::drain_errors();
        return fail(ErrorKind::Invalid, "the certificate request's signature does not verify");
    }
    auto key = crypto::EcKey::from_native(pub);
    if (!key) {
        return fail(ErrorKind::Invalid, "the certificate request's key is not P-256");
    }
    const std::string device_id = subject_serial(req.get());
    if (!valid_device_id(device_id)) {
        return fail(ErrorKind::Invalid, "the certificate request does not name a device ID (serialNumber)");
    }
    auto [code, verifier] = new_code_and_record(device_id);
    return Identity{.device_id = device_id,
                    .cert_pem = issue_cert(ca, *key, device_id, now_unix, validity_days),
                    .key_pem = {},
                    .verifier_json = std::move(verifier),
                    .setup_code = std::move(code)};
}

} // namespace keymaker::factory
