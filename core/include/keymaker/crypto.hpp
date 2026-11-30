// Cryptographic building blocks (PROTOCOL §4, §5, §7.3), on OpenSSL 3 / 4.
//
// Standard primitives only: P-256 ECDSA, SHA-256, HKDF-SHA256, HMAC-SHA256,
// AES-256-GCM. The SPAKE2+ key exchange built from them is in spake2plus.hpp.
//
// Error policy: anything that depends on peer input returns Result/bool.
// A failure of OpenSSL itself on valid input (e.g. out of memory) is treated
// as unrecoverable and aborts: the protocol must never continue on a
// half-working crypto library.
#pragma once

#include "keymaker/bytes.hpp"
#include "keymaker/constants.hpp"
#include "keymaker/error.hpp"

#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

struct evp_pkey_st; // OpenSSL EVP_PKEY, kept out of public headers

namespace keymaker::crypto {

using Hash = std::array<std::uint8_t, 32>;
using Key = SecretArray<32>;

/// A P-256 key (private or public only). Copies share the OpenSSL object.
class EcKey {
  public:
    /// Fresh random key pair.
    static Result<EcKey> generate();
    /// Key pair from a raw 32-byte private scalar (test vectors).
    static Result<EcKey> from_private_scalar(ByteView scalar);
    /// Public key from a 65-byte SEC1 uncompressed point; rejects anything not on the curve.
    static Result<EcKey> from_public_point(ByteView point);
    /// Private key from an unencrypted PKCS#8 PEM; must be P-256.
    static Result<EcKey> from_pkcs8_pem(std::string_view pem);
    /// Private key through an OpenSSL store URI (COMPUTE.md §7.1, R5): a key
    /// kept in a TPM or token by a provider configured in openssl.cnf
    /// (`handle:0x81000001` with tpm2-openssl, `pkcs11:…` with pkcs11-provider),
    /// or `file:/path`. Never prompts for a passphrase; must be P-256.
    static Result<EcKey> from_store_uri(std::string_view uri);
    /// Takes a new reference to an existing OpenSSL key; must be P-256.
    static Result<EcKey> from_native(evp_pkey_st* pkey);

    EcKey(const EcKey& other) noexcept;
    EcKey& operator=(const EcKey& other) noexcept;
    EcKey(EcKey&& other) noexcept;
    EcKey& operator=(EcKey&& other) noexcept;
    ~EcKey();

    /// 65-byte SEC1 uncompressed public point.
    [[nodiscard]] Bytes public_point() const;
    [[nodiscard]] evp_pkey_st* native() const noexcept { return pkey_; }

  private:
    explicit EcKey(evp_pkey_st* owned) noexcept : pkey_(owned) {}
    evp_pkey_st* pkey_ = nullptr;
};

/// Bytes from the operating system's CSPRNG (via OpenSSL RAND_bytes).
void os_random(std::span<std::uint8_t> out);

/// SHA-256.
Hash sha256(ByteView data);

/// TH(ctx, m1..mk) = SHA-256("TETON-PROV-v1|" || ctx || Σ u32be(len(m)) || m)
Hash transcript_hash(std::string_view ctx, std::initializer_list<ByteView> msgs);

/// HKDF-SHA256 (RFC 5869). An empty salt means the RFC default (zeros).
SecureBytes hkdf_sha256(ByteView ikm, ByteView salt, ByteView info, std::size_t length);
/// HMAC-SHA256.
Hash hmac_sha256(ByteView key, ByteView data);

/// scrypt cost parameters (RFC 7914): N (a power of two), block size r,
/// parallelism p. Memory needed is about 128 * r * (N + p) bytes.
struct ScryptParams {
    std::uint64_t n;
    std::uint32_t r;
    std::uint32_t p;
};
/// scrypt (RFC 7914), filling all of `out`. The memory limit handed to OpenSSL
/// is exactly what these parameters need, so a mistake in them fails loudly
/// instead of quietly allocating more. Aborts (ossl::fatal) if OpenSSL refuses
/// the parameters or cannot allocate the memory.
void scrypt(ByteView password, ByteView salt, const ScryptParams& params, std::span<std::uint8_t> out);
/// Constant-time equality (different lengths compare unequal).
[[nodiscard]] bool equal_ct(ByteView a, ByteView b) noexcept;

/// Record keys (PROTOCOL §4.4):
/// k_c2d || k_d2c = HKDF-SHA256(K_shared, salt = none, info = label || "|keys|" || TH, 64).
struct SessionKeys {
    Key c2d; // configurator -> device
    Key d2c; // device -> configurator

    static SessionKeys derive(const Key& k_shared, const Hash& th);
};

/// ECDSA-P256-SHA256, DER-encoded signature.
Bytes sign(const EcKey& key, ByteView msg);
/// Verifies a DER ECDSA-P256-SHA256 signature (low-S and high-S accepted).
bool verify(const EcKey& key, ByteView msg, ByteView der_sig);

/// SHA-256("TETON-PROV-v1|result|" || TH || body)  (PROTOCOL §7.3)
Hash result_digest(const Hash& th, ByteView body);

enum class Direction : std::uint8_t { C2D, D2C };

inline constexpr std::size_t kRecordIvLen = 12;
using RecordIv = std::array<std::uint8_t, kRecordIvLen>;

/// Largest inner message one record can carry (its length is a u16).
inline constexpr std::size_t kMaxRecordInner = 0xFFFF;

/// Record padding (PROTOCOL §5):
///   pt = u16be(len(m)) || m || 00 … 00
/// with len(pt) the smallest multiple of kRecordPadBlock that holds 2 + len(m).
/// Precondition: inner.size() <= kMaxRecordInner. A larger input is a caller
/// bug and aborts; SecureChannel::seal checks the size before calling this.
SecureBytes pad_record(ByteView inner);
/// Strict inverse of pad_record: whole blocks, length field in range, every
/// padding byte zero, and less than one block of padding (canonical form).
Result<SecureBytes> unpad_record(ByteView padded);

/// One sealed record body: the IV travels with the ciphertext.
struct SealedRecord {
    RecordIv iv{};
    Bytes ct; // ciphertext || tag
};

/// AES-256-GCM seal of one padded record body (PROTOCOL §5), no counter bookkeeping.
/// `plaintext` is the inner message; padding is applied here and removed by open_record.
/// AAD = label || "|record|" || direction tag || u64be(n) || TH.
/// The 96-bit IV is generated by OpenSSL's random generator, never computed
/// by Keymaker, so no IV can repeat because of a bookkeeping bug.
SealedRecord seal_record(const Key& key, Direction dir, std::uint64_t n, const Hash& th, ByteView plaintext);
/// Same with a caller-chosen IV. Test vectors and fuzz harnesses only.
Bytes seal_record_with_iv(const Key& key, Direction dir, std::uint64_t n, const Hash& th, const RecordIv& iv,
                          ByteView plaintext);
Result<SecureBytes> open_record(const Key& key, Direction dir, std::uint64_t n, const Hash& th, ByteView iv,
                                ByteView ct);

/// The encrypted channel after the handshake (PROTOCOL §5): per-direction keys,
/// counters starting at 1, strict `n == last + 1`, at most kMaxRecordsPerKey
/// records per direction.
class SecureChannel {
  public:
    SecureChannel(const SessionKeys& keys, const Hash& th, bool i_am_device);

    /// Encrypt an inner JSON message into the bytes of an `enc` record.
    /// Fails once kMaxRecordsPerKey records have been sent (the session must end),
    /// or if the record would exceed kMaxMessage (nothing is counted as sent).
    Result<Bytes> seal(ByteView inner);
    /// Decrypt an `enc` record body, enforcing the counter sequence and limit.
    Result<SecureBytes> open(std::uint64_t n, std::string_view iv_b64, std::string_view ct_b64);

    [[nodiscard]] const Hash& transcript_hash() const noexcept { return th_; }

  private:
    Key send_;
    Key recv_;
    Direction send_dir_;
    Direction recv_dir_;
    Hash th_;
    std::uint64_t sent_ = 0;
    std::uint64_t received_ = 0;
};

} // namespace keymaker::crypto
