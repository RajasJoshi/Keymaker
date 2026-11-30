#include "keymaker/crypto.hpp"

#include "aead.hpp"
#include "keymaker/base64.hpp"
#include "keymaker/msg.hpp"
#include "ossl.hpp"

#include <algorithm>
#include <climits>
#include <cstdlib>
#include <initializer_list>
#include <iostream>
#include <limits>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/obj_mac.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/store.h>
#include <openssl/ui.h>

namespace keymaker::crypto {

namespace {

constexpr const char* kGroup = "prime256v1";

bool is_p256(const EVP_PKEY* p) {
    if (p == nullptr || EVP_PKEY_is_a(p, "EC") != 1) {
        return false;
    }
    std::array<char, 32> name{};
    std::size_t len = 0;
    if (EVP_PKEY_get_utf8_string_param(p, OSSL_PKEY_PARAM_GROUP_NAME, name.data(), name.size(), &len) != 1) {
        return false;
    }
    return std::string_view(name.data(), len) == kGroup;
}

std::array<std::uint8_t, 4> direction_tag(Direction d) {
    return d == Direction::C2D ? std::array<std::uint8_t, 4>{'C', '2', 'D', 0}
                               : std::array<std::uint8_t, 4>{'D', '2', 'C', 0};
}

/// AAD = label || "|record|" || direction tag || u64be(n) || TH. The counter is
/// authenticated here because the IV is random and no longer encodes it.
Bytes record_aad(Direction d, std::uint64_t n, const Hash& th) {
    Bytes aad(kLabel.begin(), kLabel.end());
    constexpr std::string_view kRecord = "|record|";
    aad.insert(aad.end(), kRecord.begin(), kRecord.end());
    const auto tag = direction_tag(d);
    aad.insert(aad.end(), tag.begin(), tag.end());
    for (int shift = 56; shift >= 0; shift -= 8) {
        aad.push_back(static_cast<std::uint8_t>(n >> static_cast<unsigned>(shift)));
    }
    aad.insert(aad.end(), th.begin(), th.end());
    return aad;
}

} // namespace

// ------------------------------------------------------------------ EcKey

EcKey::EcKey(const EcKey& other) noexcept : pkey_(other.pkey_) {
    if (pkey_ != nullptr) {
        EVP_PKEY_up_ref(pkey_);
    }
}
EcKey& EcKey::operator=(const EcKey& other) noexcept {
    if (this != &other) {
        EcKey copy(other);
        std::swap(pkey_, copy.pkey_);
    }
    return *this;
}
EcKey::EcKey(EcKey&& other) noexcept : pkey_(std::exchange(other.pkey_, nullptr)) {}
EcKey& EcKey::operator=(EcKey&& other) noexcept {
    if (this != &other) {
        EVP_PKEY_free(pkey_);
        pkey_ = std::exchange(other.pkey_, nullptr);
    }
    return *this;
}
EcKey::~EcKey() {
    EVP_PKEY_free(pkey_);
}

Result<EcKey> EcKey::generate() {
    // Typed calls instead of the variadic EVP_PKEY_Q_keygen.
    const ossl::PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
    EVP_PKEY* p = nullptr;
    if (!ctx || EVP_PKEY_keygen_init(ctx.get()) != 1 || EVP_PKEY_CTX_set_group_name(ctx.get(), kGroup) != 1 ||
        EVP_PKEY_generate(ctx.get(), &p) != 1 || p == nullptr) {
        ossl::fatal("EVP_PKEY_generate");
    }
    return EcKey(p);
}

Result<EcKey> EcKey::from_native(EVP_PKEY* pkey) {
    if (!is_p256(pkey)) {
        return fail(ErrorKind::Invalid, "key is not P-256");
    }
    EVP_PKEY_up_ref(pkey);
    return EcKey(pkey);
}

Result<EcKey> EcKey::from_private_scalar(ByteView scalar) {
    if (scalar.size() != 32) {
        return fail(ErrorKind::Invalid, "private scalar must be 32 bytes");
    }
    // Secure BIGNUM: OpenSSL keeps it (and the parameter copy below) in
    // memory it clears on free.
    const ossl::SecretBnPtr priv(BN_secure_new());
    if (priv && BN_bin2bn(scalar.data(), 32, priv.get()) == nullptr) {
        ossl::fatal("BN_bin2bn");
    }
    const ossl::EcGroupPtr group(EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1));
    const ossl::BnCtxPtr bctx(BN_CTX_new());
    const ossl::EcPointPtr pub(group ? EC_POINT_new(group.get()) : nullptr);
    if (!priv || !group || !bctx || !pub) {
        ossl::fatal("from_private_scalar alloc");
    }
    if (BN_is_zero(priv.get()) == 1 || BN_cmp(priv.get(), EC_GROUP_get0_order(group.get())) >= 0) {
        return fail(ErrorKind::Invalid, "private scalar out of range");
    }
    std::array<std::uint8_t, kEpkLen> point{};
    if (EC_POINT_mul(group.get(), pub.get(), priv.get(), nullptr, nullptr, bctx.get()) != 1 ||
        EC_POINT_point2oct(group.get(), pub.get(), POINT_CONVERSION_UNCOMPRESSED, point.data(), point.size(),
                           bctx.get()) != point.size()) {
        ossl::fatal("EC_POINT_mul");
    }
    const ossl::ParamBldPtr bld(OSSL_PARAM_BLD_new());
    if (!bld || OSSL_PARAM_BLD_push_utf8_string(bld.get(), OSSL_PKEY_PARAM_GROUP_NAME, kGroup, 0) != 1 ||
        OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_PRIV_KEY, priv.get()) != 1 ||
        OSSL_PARAM_BLD_push_octet_string(bld.get(), OSSL_PKEY_PARAM_PUB_KEY, point.data(), point.size()) != 1) {
        ossl::fatal("OSSL_PARAM_BLD");
    }
    const ossl::ParamPtr params(OSSL_PARAM_BLD_to_param(bld.get()));
    const ossl::PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
    EVP_PKEY* out = nullptr;
    if (!params || !ctx || EVP_PKEY_fromdata_init(ctx.get()) != 1 ||
        EVP_PKEY_fromdata(ctx.get(), &out, EVP_PKEY_KEYPAIR, params.get()) != 1) {
        ossl::fatal("EVP_PKEY_fromdata(keypair)");
    }
    return EcKey(out);
}

Result<EcKey> EcKey::from_public_point(ByteView point) {
    if (point.size() != kEpkLen || point.front() != 0x04) {
        return fail(ErrorKind::Protocol, "ephemeral key must be a 65-byte uncompressed P-256 point");
    }
    const ossl::ParamBldPtr bld(OSSL_PARAM_BLD_new());
    if (!bld || OSSL_PARAM_BLD_push_utf8_string(bld.get(), OSSL_PKEY_PARAM_GROUP_NAME, kGroup, 0) != 1 ||
        OSSL_PARAM_BLD_push_octet_string(bld.get(), OSSL_PKEY_PARAM_PUB_KEY, point.data(), point.size()) != 1) {
        ossl::fatal("OSSL_PARAM_BLD");
    }
    const ossl::ParamPtr params(OSSL_PARAM_BLD_to_param(bld.get()));
    const ossl::PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
    if (!params || !ctx || EVP_PKEY_fromdata_init(ctx.get()) != 1) {
        ossl::fatal("EVP_PKEY_fromdata_init");
    }
    EVP_PKEY* raw = nullptr;
    if (EVP_PKEY_fromdata(ctx.get(), &raw, EVP_PKEY_PUBLIC_KEY, params.get()) != 1) {
        ossl::drain_errors();
        return fail(ErrorKind::Protocol, "ephemeral key is not a valid P-256 point");
    }
    ossl::PkeyPtr pk(raw);
    // Full public-key validation: on the curve, not the point at infinity, correct order.
    const ossl::PkeyCtxPtr vctx(EVP_PKEY_CTX_new_from_pkey(nullptr, pk.get(), nullptr));
    if (!vctx || EVP_PKEY_public_check(vctx.get()) != 1) {
        ossl::drain_errors();
        return fail(ErrorKind::Protocol, "ephemeral key is not a valid P-256 point");
    }
    return EcKey(pk.release());
}

Result<EcKey> EcKey::from_pkcs8_pem(std::string_view pem) {
    const ossl::BioPtr bio(BIO_new_mem_buf(pem.data(), ossl::to_int(pem.size())));
    if (!bio) {
        ossl::fatal("BIO_new_mem_buf");
    }
    // Refuse encrypted keys instead of prompting for a passphrase on a terminal.
    const auto no_passphrase = [](char* /*buf*/, int /*size*/, int /*rw*/, void* /*u*/) -> int { return 0; };
    ossl::PkeyPtr pk(PEM_read_bio_PrivateKey(bio.get(), nullptr, no_passphrase, nullptr));
    if (!pk) {
        ossl::drain_errors();
        return fail(ErrorKind::Invalid, "device key is not an unencrypted PKCS#8 PEM key");
    }
    if (!is_p256(pk.get())) {
        return fail(ErrorKind::Invalid, "device key is not P-256");
    }
    return EcKey(pk.release());
}

Result<EcKey> EcKey::from_store_uri(std::string_view uri) {
    const std::string u(uri);
    // UI_null(): a key that needs a PIN or passphrase fails instead of prompting.
    OSSL_STORE_CTX* ctx = OSSL_STORE_open(u.c_str(), UI_null(), nullptr, nullptr, nullptr);
    if (ctx == nullptr) {
        ossl::drain_errors();
        return fail(ErrorKind::Invalid, "device key URI cannot be opened (is its OpenSSL provider configured?)");
    }
    EVP_PKEY* found = nullptr;
    if (OSSL_STORE_expect(ctx, OSSL_STORE_INFO_PKEY) == 1) {
        while (found == nullptr && OSSL_STORE_eof(ctx) == 0) {
            OSSL_STORE_INFO* info = OSSL_STORE_load(ctx);
            if (info == nullptr) {
                if (OSSL_STORE_error(ctx) != 0) {
                    break;
                }
                continue;
            }
            if (OSSL_STORE_INFO_get_type(info) == OSSL_STORE_INFO_PKEY) {
                found = OSSL_STORE_INFO_get1_PKEY(info);
            }
            OSSL_STORE_INFO_free(info);
        }
    }
    (void)OSSL_STORE_close(ctx);
    ossl::drain_errors();
    ossl::PkeyPtr pk(found);
    if (!pk) {
        return fail(ErrorKind::Invalid, "device key URI holds no usable private key");
    }
    if (!is_p256(pk.get())) {
        return fail(ErrorKind::Invalid, "device key is not P-256");
    }
    return EcKey(pk.release());
}

Bytes EcKey::public_point() const {
    Bytes out(kEpkLen);
    std::size_t len = 0;
    if (EVP_PKEY_get_octet_string_param(pkey_, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, out.data(), out.size(), &len) != 1 ||
        len != kEpkLen || out.front() != 0x04) {
        ossl::fatal("public_point");
    }
    return out;
}

// ------------------------------------------------------------------ primitives

void os_random(std::span<std::uint8_t> out) {
    if (!out.empty() && RAND_bytes(out.data(), ossl::to_int(out.size())) != 1) {
        ossl::fatal("RAND_bytes");
    }
}

namespace {
class Sha256 {
  public:
    Sha256() : md_(ossl::fetch_md("SHA2-256")), ctx_(EVP_MD_CTX_new()) {
        if (!ctx_ || EVP_DigestInit_ex2(ctx_.get(), md_.get(), nullptr) != 1) {
            ossl::fatal("EVP_DigestInit_ex2");
        }
    }
    void update(ByteView data) {
        if (EVP_DigestUpdate(ctx_.get(), data.data(), data.size()) != 1) {
            ossl::fatal("EVP_DigestUpdate");
        }
    }
    void update(std::string_view s) { update(as_bytes(s)); }
    Hash finish() {
        Hash out{};
        unsigned int len = 0;
        if (EVP_DigestFinal_ex(ctx_.get(), out.data(), &len) != 1 || len != out.size()) {
            ossl::fatal("EVP_DigestFinal_ex");
        }
        return out;
    }

  private:
    ossl::MdPtr md_; // declared before ctx_: initialised first
    ossl::MdCtxPtr ctx_;
};
} // namespace

Hash sha256(ByteView data) {
    Sha256 h;
    h.update(data);
    return h.finish();
}

Hash transcript_hash(std::string_view ctx, std::initializer_list<ByteView> msgs) {
    Sha256 h;
    h.update(kLabel);
    h.update("|");
    h.update(ctx);
    for (const ByteView m : msgs) {
        if (m.size() > std::numeric_limits<std::uint32_t>::max()) {
            ossl::fatal("transcript message too long");
        }
        const auto len = static_cast<std::uint32_t>(m.size());
        const std::array<std::uint8_t, 4> be{static_cast<std::uint8_t>(len >> 24U),
                                             static_cast<std::uint8_t>(len >> 16U),
                                             static_cast<std::uint8_t>(len >> 8U), static_cast<std::uint8_t>(len)};
        h.update(be);
        h.update(m);
    }
    return h.finish();
}

SecureBytes hkdf_sha256(ByteView ikm, ByteView salt, ByteView info, std::size_t length) {
    const ossl::KdfPtr kdf = ossl::fetch_kdf("HKDF");
    const ossl::KdfCtxPtr kctx(EVP_KDF_CTX_new(kdf.get()));
    if (!kctx) {
        ossl::fatal("EVP_KDF_CTX_new(HKDF)");
    }
    std::string digest = "SHA2-256";
    // OSSL_PARAM_construct_* take non-const pointers but only read them.
    // NOLINTBEGIN(cppcoreguidelines-pro-type-const-cast)
    std::array<OSSL_PARAM, 5> params{
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest.data(), 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, const_cast<std::uint8_t*>(ikm.data()), ikm.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, const_cast<std::uint8_t*>(info.data()), info.size()),
        OSSL_PARAM_construct_end(),
        OSSL_PARAM_construct_end(),
    };
    if (!salt.empty()) { // no salt = RFC 5869 default (HashLen zero bytes)
        params[3] =
            OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, const_cast<std::uint8_t*>(salt.data()), salt.size());
    }
    // NOLINTEND(cppcoreguidelines-pro-type-const-cast)
    SecureBytes out(length);
    if (EVP_KDF_derive(kctx.get(), out.data(), out.size(), params.data()) != 1) {
        ossl::fatal("EVP_KDF_derive(HKDF)");
    }
    return out;
}

void scrypt(ByteView password, ByteView salt, const ScryptParams& params, std::span<std::uint8_t> out) {
    const ossl::KdfPtr kdf = ossl::fetch_kdf("SCRYPT");
    const ossl::KdfCtxPtr kctx(EVP_KDF_CTX_new(kdf.get()));
    if (!kctx) {
        ossl::fatal("EVP_KDF_CTX_new(SCRYPT)");
    }
    std::uint64_t n = params.n;
    std::uint32_t r = params.r;
    std::uint32_t p = params.p;
    // OpenSSL's own check: p * 128r bytes for B plus 128r * (N + 2) for V.
    std::uint64_t maxmem = std::uint64_t{128} * r * (n + 2 + p);
    // NOLINTBEGIN(cppcoreguidelines-pro-type-const-cast): OSSL_PARAM only reads these
    const std::array<OSSL_PARAM, 7> kp{
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, const_cast<std::uint8_t*>(password.data()),
                                          password.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, const_cast<std::uint8_t*>(salt.data()), salt.size()),
        OSSL_PARAM_construct_uint64(OSSL_KDF_PARAM_SCRYPT_N, &n),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_SCRYPT_R, &r),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_SCRYPT_P, &p),
        OSSL_PARAM_construct_uint64(OSSL_KDF_PARAM_SCRYPT_MAXMEM, &maxmem),
        OSSL_PARAM_construct_end(),
    };
    // NOLINTEND(cppcoreguidelines-pro-type-const-cast)
    if (EVP_KDF_derive(kctx.get(), out.data(), out.size(), kp.data()) != 1) {
        ossl::fatal("EVP_KDF_derive(SCRYPT)");
    }
}

Hash hmac_sha256(ByteView key, ByteView data) {
    Hash out{};
    std::size_t len = 0;
    if (EVP_Q_mac(nullptr, "HMAC", nullptr, "SHA2-256", nullptr, key.data(), key.size(), data.data(), data.size(),
                  out.data(), out.size(), &len) == nullptr ||
        len != out.size()) {
        ossl::fatal("EVP_Q_mac(HMAC)");
    }
    return out;
}

bool equal_ct(ByteView a, ByteView b) noexcept {
    return a.size() == b.size() && CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

SessionKeys SessionKeys::derive(const Key& k_shared, const Hash& th) {
    Bytes info(kLabel.begin(), kLabel.end());
    const std::string_view keys_tag = "|keys|";
    info.insert(info.end(), keys_tag.begin(), keys_tag.end());
    info.insert(info.end(), th.begin(), th.end());
    const SecureBytes okm = hkdf_sha256(k_shared.bytes, {}, info, 64);
    SessionKeys k;
    const std::span<const std::uint8_t> all(okm);
    std::ranges::copy(all.subspan(0, 32), k.c2d.bytes.begin());
    std::ranges::copy(all.subspan(32, 32), k.d2c.bytes.begin());
    return k;
}

Bytes sign(const EcKey& key, ByteView msg) {
    const ossl::MdCtxPtr md(EVP_MD_CTX_new());
    std::size_t len = 0;
    if (!md || EVP_DigestSignInit_ex(md.get(), nullptr, "SHA256", nullptr, nullptr, key.native(), nullptr) != 1 ||
        EVP_DigestSign(md.get(), nullptr, &len, msg.data(), msg.size()) != 1) {
        ossl::fatal("EVP_DigestSignInit_ex");
    }
    Bytes sig(len);
    if (EVP_DigestSign(md.get(), sig.data(), &len, msg.data(), msg.size()) != 1) {
        ossl::fatal("EVP_DigestSign");
    }
    sig.resize(len);
    return sig;
}

bool verify(const EcKey& key, ByteView msg, ByteView der_sig) {
    const ossl::MdCtxPtr md(EVP_MD_CTX_new());
    if (!md || EVP_DigestVerifyInit_ex(md.get(), nullptr, "SHA256", nullptr, nullptr, key.native(), nullptr) != 1) {
        ossl::fatal("EVP_DigestVerifyInit_ex");
    }
    // OpenSSL rejects non-canonical DER; both low-S and high-S are valid ECDSA.
    const int r = EVP_DigestVerify(md.get(), der_sig.data(), der_sig.size(), msg.data(), msg.size());
    ossl::drain_errors();
    return r == 1;
}

Hash result_digest(const Hash& th, ByteView body) {
    Sha256 h;
    h.update(kLabel);
    h.update("|result|");
    h.update(th);
    h.update(body);
    return h.finish();
}

// ------------------------------------------------------------------ AES-256-GCM

SecureBytes pad_record(ByteView inner) {
    if (inner.size() > kMaxRecordInner) {
        std::cerr << "keymaker: record message too large to pad (caller bug)\n";
        std::abort();
    }
    const std::size_t used = 2 + inner.size();
    const std::size_t total = (used + kRecordPadBlock - 1) / kRecordPadBlock * kRecordPadBlock;
    SecureBytes out;
    out.reserve(total);
    out.push_back(static_cast<std::uint8_t>(inner.size() >> 8U));
    out.push_back(static_cast<std::uint8_t>(inner.size() & 0xFFU));
    out.insert(out.end(), inner.begin(), inner.end());
    out.resize(total, 0);
    return out;
}

Result<SecureBytes> unpad_record(ByteView padded) {
    if (padded.empty() || padded.size() % kRecordPadBlock != 0) {
        return fail(ErrorKind::BadRecord, "record padding: not a whole number of blocks");
    }
    const std::size_t len = (std::size_t{padded.front()} << 8U) | std::size_t{padded.subspan(1).front()};
    if (len > padded.size() - 2) {
        return fail(ErrorKind::BadRecord, "record padding: length field out of range");
    }
    const ByteView padding = padded.subspan(2 + len);
    if (padding.size() >= kRecordPadBlock) {
        return fail(ErrorKind::BadRecord, "record padding: more than one block of padding");
    }
    if (!std::ranges::all_of(padding, [](std::uint8_t b) { return b == 0; })) {
        return fail(ErrorKind::BadRecord, "record padding: non-zero padding byte");
    }
    const ByteView inner = padded.subspan(2, len);
    return SecureBytes(inner.begin(), inner.end());
}

SealedRecord seal_record(const Key& key, Direction dir, std::uint64_t n, const Hash& th, ByteView plaintext) {
    const SecureBytes padded = pad_record(plaintext);
    aead::Sealed sealed = aead::seal(key.bytes, record_aad(dir, n, th), padded);
    return SealedRecord{.iv = sealed.iv, .ct = std::move(sealed.ct)};
}

Bytes seal_record_with_iv(const Key& key, Direction dir, std::uint64_t n, const Hash& th, const RecordIv& iv,
                          ByteView plaintext) {
    const SecureBytes padded = pad_record(plaintext);
    return aead::seal_with_iv(key.bytes, iv, record_aad(dir, n, th), padded);
}

Result<SecureBytes> open_record(const Key& key, Direction dir, std::uint64_t n, const Hash& th, ByteView iv,
                                ByteView ct) {
    auto pt = aead::open(key.bytes, iv, record_aad(dir, n, th), ct);
    if (!pt) {
        return fail(ErrorKind::BadRecord, "record failed authentication");
    }
    // Only an authenticated peer (one holding the session key) can reach this.
    return unpad_record(*pt);
}

SecureChannel::SecureChannel(const SessionKeys& keys, const Hash& th, bool i_am_device)
    : send_(i_am_device ? keys.d2c : keys.c2d), recv_(i_am_device ? keys.c2d : keys.d2c),
      send_dir_(i_am_device ? Direction::D2C : Direction::C2D),
      recv_dir_(i_am_device ? Direction::C2D : Direction::D2C), th_(th) {}

Result<Bytes> SecureChannel::seal(ByteView inner) {
    if (sent_ >= kMaxRecordsPerKey) {
        return fail(ErrorKind::Sequence, "record limit for this session reached");
    }
    if (inner.size() > kMaxRecordInner) {
        return fail(ErrorKind::Invalid, "message too large for one record");
    }
    ++sent_;
    const SealedRecord rec = seal_record(send_, send_dir_, sent_, th_, inner);
    Bytes out = msg::record(sent_, base64::encode(rec.iv), base64::encode(rec.ct));
    if (out.size() > kMaxMessage) {
        // Nothing leaves: the counter goes back, and the next record reuses n
        // with a fresh random IV.
        --sent_;
        return fail(ErrorKind::Invalid, "message too large for one record");
    }
    return out;
}

Result<SecureBytes> SecureChannel::open(std::uint64_t n, std::string_view iv_b64, std::string_view ct_b64) {
    const std::uint64_t expected = received_ + 1;
    if (n != expected) {
        return fail(ErrorKind::Sequence, "record counter out of sequence (expected " + std::to_string(expected) +
                                             ", got " + std::to_string(n) + ")");
    }
    if (n > kMaxRecordsPerKey) {
        return fail(ErrorKind::Sequence, "record limit for this session reached");
    }
    auto iv = base64::decode(iv_b64);
    if (!iv || iv->size() != kRecordIvLen) {
        return fail(ErrorKind::Protocol, "record iv: must be 12 bytes of base64");
    }
    auto ct = base64::decode(ct_b64);
    if (!ct) {
        return fail(ErrorKind::Protocol, "record ciphertext: invalid base64");
    }
    auto pt = open_record(recv_, recv_dir_, n, th_, *iv, *ct);
    if (!pt) {
        return pt;
    }
    received_ = expected;
    return pt;
}

} // namespace keymaker::crypto
