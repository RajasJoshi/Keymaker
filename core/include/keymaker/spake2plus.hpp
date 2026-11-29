// SPAKE2+ (RFC 9383), ciphersuite P256-SHA256-HKDF-HMAC-SHA256 (PROTOCOL §4).
//
// The configurator is the Prover: it knows the setup code from the label.
// The gateway is the Verifier: the factory stores only the registration record
// (w0, L = w1*P), never the code itself.
//
// What this gives: both sides prove they know the code at the same time, and a
// wrong guess reveals nothing that can be tested offline. Each connection is
// worth exactly one guess, which the gateway's lockout limits.
//
// Built on OpenSSL's P-256 point arithmetic. Secret scalars live in
// BN_secure memory with BN_FLG_CONSTTIME, and every scalar multiplication is a
// single-scalar call so OpenSSL uses its constant-time ladder.
#pragma once

#include "keymaker/bytes.hpp"
#include "keymaker/crypto.hpp"
#include "keymaker/error.hpp"
#include "keymaker/label.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace keymaker::spake2plus {

inline constexpr std::size_t kPointLen = 65; // SEC1 uncompressed
inline constexpr std::size_t kScalarLen = 32;
inline constexpr std::size_t kConfirmLen = 32;
/// scrypt cost for w0/w1 (PROTOCOL §4.1): 128 MiB and about 0.3 s per
/// derivation on a laptop. Only the factory (once per device) and the
/// configurator (once per session) pay it; the gateway never derives anything,
/// so the cost lands on whoever tries codes against a stolen record.
inline constexpr crypto::ScryptParams kScrypt{.n = std::uint64_t{1} << 17U, .r = 8, .p = 1};
inline constexpr std::string_view kContext = "TETON-PROV-v1|spake2plus";

using Point = std::array<std::uint8_t, kPointLen>;
using Scalar = SecretArray<kScalarLen>;
using Confirm = std::array<std::uint8_t, kConfirmLen>;

/// Identities bound into the transcript (RFC 9383 §3.4).
struct Params {
    std::string context;
    std::string id_prover;
    std::string id_verifier;
};
/// Keymaker: context kContext, anonymous configurator, verifier "Teton-<ID>".
Params keymaker_params(std::string_view device_id);

/// The Prover's secrets, derived from the setup code (configurator side).
struct ProverSecrets {
    Scalar w0;
    Scalar w1;
    /// Both must be 32-byte big-endian scalars in [0, n-1] (test vectors).
    static Result<ProverSecrets> from_bytes(ByteView w0, ByteView w1);
};

/// The registration record the gateway stores: w0 and L = w1*P.
struct VerifierRecord {
    Scalar w0;
    Point L{};
    /// Validates w0 < n and that L is a P-256 point other than the identity.
    static Result<VerifierRecord> from_bytes(ByteView w0, ByteView L);
};

/// RFC 9383 §3.2 with scrypt producing 80 bytes:
/// w0s || w1s = scrypt(len(pw)||pw || len(idProver)||idProver || len(idVerifier)||idVerifier,
///                     salt, cost); w0 = w0s mod n, w1 = w1s mod n.
ProverSecrets derive_secrets(ByteView password, const Params& params, ByteView salt, const crypto::ScryptParams& cost);
/// Keymaker profile: password = the 10 code digits,
/// salt = SHA-256("TETON-PROV-v1|spake2plus-salt|" || device ID), kScrypt.
ProverSecrets derive_secrets(const SetupCode& code, std::string_view device_id);
crypto::Hash keymaker_salt(std::string_view device_id);
/// Registration (factory): the record for these secrets.
VerifierRecord make_record(const ProverSecrets& secrets);

/// Result of a run. confirm_p is what the Prover sends and the Verifier
/// expects; confirm_v the other way round. Use k_shared only after the peer's
/// confirmation value has been checked (with crypto::equal_ct).
struct Keys {
    crypto::Key k_shared;
    Confirm confirm_p{};
    Confirm confirm_v{};
};

class Prover {
  public:
    /// Fresh random x.
    static Prover start(const ProverSecrets& secrets, Params params);
    /// Fixed x: test vectors and fuzz harnesses only.
    static Result<Prover> start_with_scalar(const ProverSecrets& secrets, Params params, ByteView x);

    /// shareP = x*P + w0*M
    [[nodiscard]] const Point& share() const noexcept { return share_p_; }
    /// Takes shareV; rejects invalid points and identity results.
    [[nodiscard]] Result<Keys> finish(ByteView share_v) const;

  private:
    Prover(ProverSecrets s, Params p, Scalar x);
    ProverSecrets secrets_;
    Params params_;
    Scalar x_;
    Point share_p_{};
};

struct VerifierReply {
    Point share_v{}; // shareV = y*P + w0*N
    Keys keys;
};

/// The Verifier's whole computation, done when shareP arrives (fresh random y).
Result<VerifierReply> respond(const VerifierRecord& record, const Params& params, ByteView share_p);
/// Fixed y: test vectors and fuzz harnesses only.
Result<VerifierReply> respond_with_scalar(const VerifierRecord& record, const Params& params, ByteView share_p,
                                          ByteView y);

} // namespace keymaker::spake2plus
