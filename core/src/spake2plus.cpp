#include "keymaker/spake2plus.hpp"

#include "ossl.hpp"

#include <algorithm>
#include <openssl/core_names.h>
#include <openssl/obj_mac.h>
#include <span>
#include <utility>

namespace keymaker::spake2plus {

namespace {

// RFC 9383 §4, P-256: the published points M and N, uncompressed.
constexpr Point kM{
    0x04, 0x88, 0x6e, 0x2f, 0x97, 0xac, 0xe4, 0x6e, 0x55, 0xba, 0x9d, 0xd7, 0x24, 0x25, 0x79, 0xf2, 0x99,
    0x3b, 0x64, 0xe1, 0x6e, 0xf3, 0xdc, 0xab, 0x95, 0xaf, 0xd4, 0x97, 0x33, 0x3d, 0x8f, 0xa1, 0x2f, 0x5f,
    0xf3, 0x55, 0x16, 0x3e, 0x43, 0xce, 0x22, 0x4e, 0x0b, 0x0e, 0x65, 0xff, 0x02, 0xac, 0x8e, 0x5c, 0x7b,
    0xe0, 0x94, 0x19, 0xc7, 0x85, 0xe0, 0xca, 0x54, 0x7d, 0x55, 0xa1, 0x2e, 0x2d, 0x20,
};
constexpr Point kN{
    0x04, 0xd8, 0xbb, 0xd6, 0xc6, 0x39, 0xc6, 0x29, 0x37, 0xb0, 0x4d, 0x99, 0x7f, 0x38, 0xc3, 0x77, 0x07,
    0x19, 0xc6, 0x29, 0xd7, 0x01, 0x4d, 0x49, 0xa2, 0x4b, 0x4f, 0x98, 0xba, 0xa1, 0x29, 0x2b, 0x49, 0x07,
    0xd6, 0x0a, 0xa6, 0xbf, 0xad, 0xe4, 0x50, 0x08, 0xa6, 0x36, 0x33, 0x7f, 0x51, 0x68, 0xc6, 0x4d, 0x9b,
    0xd3, 0x60, 0x34, 0x80, 0x8c, 0xd5, 0x64, 0x49, 0x0b, 0x1e, 0x65, 0x6e, 0xdb, 0xe7,
};

/// One P-256 context per computation (group + secure BN_CTX).
class Curve {
  public:
    Curve() : group_(EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1)), ctx_(BN_CTX_secure_new()) {
        if (!group_ || !ctx_) {
            ossl::fatal("P-256 group");
        }
    }

    [[nodiscard]] const BIGNUM* order() const { return EC_GROUP_get0_order(group_.get()); }
    [[nodiscard]] BN_CTX* ctx() const { return ctx_.get(); }

    [[nodiscard]] ossl::EcPointPtr point() const {
        ossl::EcPointPtr p(EC_POINT_new(group_.get()));
        if (!p) {
            ossl::fatal("EC_POINT_new");
        }
        return p;
    }

    /// Uncompressed, on the curve, not the identity. (P-256 has cofactor 1, so
    /// every curve point other than the identity is in the prime-order group.)
    [[nodiscard]] Result<ossl::EcPointPtr> decode(ByteView bytes) const {
        if (bytes.size() != kPointLen || bytes[0] != 0x04) {
            return fail(ErrorKind::Protocol, "SPAKE2+ share: not an uncompressed P-256 point");
        }
        ossl::EcPointPtr p = point();
        if (EC_POINT_oct2point(group_.get(), p.get(), bytes.data(), bytes.size(), ctx()) != 1 ||
            EC_POINT_is_on_curve(group_.get(), p.get(), ctx()) != 1 ||
            EC_POINT_is_at_infinity(group_.get(), p.get()) == 1) {
            ossl::drain_errors();
            return fail(ErrorKind::Protocol, "SPAKE2+ share: invalid P-256 point");
        }
        return p;
    }

    [[nodiscard]] Point encode(const EC_POINT* p) const {
        Point out{};
        if (EC_POINT_point2oct(group_.get(), p, POINT_CONVERSION_UNCOMPRESSED, out.data(), out.size(), ctx()) !=
            out.size()) {
            ossl::fatal("EC_POINT_point2oct");
        }
        return out;
    }

    [[nodiscard]] bool is_identity(const EC_POINT* p) const { return EC_POINT_is_at_infinity(group_.get(), p) == 1; }

    /// k*P (generator). Single-scalar form: OpenSSL's constant-time path.
    [[nodiscard]] ossl::EcPointPtr mul_g(const BIGNUM* k) const {
        ossl::EcPointPtr r = point();
        if (EC_POINT_mul(group_.get(), r.get(), k, nullptr, nullptr, ctx()) != 1) {
            ossl::fatal("EC_POINT_mul(G)");
        }
        return r;
    }
    /// k*Q. Single-scalar form: OpenSSL's constant-time path.
    [[nodiscard]] ossl::EcPointPtr mul(const EC_POINT* q, const BIGNUM* k) const {
        ossl::EcPointPtr r = point();
        if (EC_POINT_mul(group_.get(), r.get(), nullptr, q, k, ctx()) != 1) {
            ossl::fatal("EC_POINT_mul");
        }
        return r;
    }
    [[nodiscard]] ossl::EcPointPtr add(const EC_POINT* a, const EC_POINT* b) const {
        ossl::EcPointPtr r = point();
        if (EC_POINT_add(group_.get(), r.get(), a, b, ctx()) != 1) {
            ossl::fatal("EC_POINT_add");
        }
        return r;
    }
    /// a - b
    [[nodiscard]] ossl::EcPointPtr sub(const EC_POINT* a, const EC_POINT* b) const {
        const ossl::EcPointPtr nb = point();
        if (EC_POINT_copy(nb.get(), b) != 1 || EC_POINT_invert(group_.get(), nb.get(), ctx()) != 1) {
            ossl::fatal("EC_POINT_invert");
        }
        return add(a, nb.get());
    }

    /// The fixed points M and N.
    [[nodiscard]] ossl::EcPointPtr fixed(const Point& bytes) const {
        auto p = decode(bytes);
        if (!p) {
            ossl::fatal("SPAKE2+ M/N constant");
        }
        return std::move(*p);
    }

  private:
    ossl::EcGroupPtr group_;
    ossl::BnCtxPtr ctx_;
};

/// A secret scalar in secure memory, flagged for constant-time use.
ossl::SecretBnPtr secret_bn(ByteView be) {
    ossl::SecretBnPtr bn(BN_secure_new());
    if (!bn || BN_bin2bn(be.data(), static_cast<int>(be.size()), bn.get()) == nullptr) {
        ossl::fatal("BN_bin2bn");
    }
    BN_set_flags(bn.get(), BN_FLG_CONSTTIME);
    return bn;
}

Scalar to_scalar(const BIGNUM* bn) {
    Scalar out;
    if (BN_bn2binpad(bn, out.bytes.data(), static_cast<int>(out.bytes.size())) != static_cast<int>(kScalarLen)) {
        ossl::fatal("BN_bn2binpad");
    }
    return out;
}

/// 32 bytes, interpreted big-endian, must be < n.
Result<Scalar> checked_scalar(const Curve& c, ByteView be, std::string_view what) {
    if (be.size() != kScalarLen) {
        return fail(ErrorKind::Invalid, std::string(what) + ": must be 32 bytes");
    }
    const ossl::SecretBnPtr bn = secret_bn(be);
    if (BN_cmp(bn.get(), c.order()) >= 0) {
        return fail(ErrorKind::Invalid, std::string(what) + ": not below the group order");
    }
    return to_scalar(bn.get());
}

/// Uniform in [1, n-1].
Scalar random_scalar(const Curve& c) {
    const ossl::SecretBnPtr r(BN_secure_new());
    if (!r) {
        ossl::fatal("BN_secure_new");
    }
    do { // NOLINT(cppcoreguidelines-avoid-do-while): retry on the (2^-256) zero case
        if (BN_priv_rand_range_ex(r.get(), c.order(), 0, c.ctx()) != 1) {
            ossl::fatal("BN_priv_rand_range_ex");
        }
    } while (BN_is_zero(r.get()) == 1);
    return to_scalar(r.get());
}

/// RFC 9383 len(S) || S, with an 8-byte little-endian length.
void append_lp(SecureBytes& out, ByteView s) {
    std::uint64_t n = s.size();
    for (int i = 0; i < 8; ++i) {
        out.push_back(static_cast<std::uint8_t>(n & 0xFFU));
        n >>= 8U;
    }
    out.insert(out.end(), s.begin(), s.end());
}

/// TT -> K_main -> confirmation keys, confirmation values, K_shared (RFC 9383 §3.4).
Keys key_schedule(const Params& p, const Point& x_share, const Point& y_share, const Point& z, const Point& v,
                  const Scalar& w0) {
    SecureBytes tt; // holds Z, V and w0: wiped on release
    append_lp(tt, as_bytes(p.context));
    append_lp(tt, as_bytes(p.id_prover));
    append_lp(tt, as_bytes(p.id_verifier));
    append_lp(tt, kM);
    append_lp(tt, kN);
    append_lp(tt, x_share);
    append_lp(tt, y_share);
    append_lp(tt, z);
    append_lp(tt, v);
    append_lp(tt, w0.bytes);

    crypto::Key k_main;
    {
        crypto::Hash h = crypto::sha256(tt);
        std::ranges::copy(h, k_main.bytes.begin());
        secure_wipe(h.data(), h.size());
    }
    const SecureBytes ck = crypto::hkdf_sha256(k_main.bytes, {}, as_bytes("ConfirmationKeys"), 2 * kConfirmLen);
    const std::span<const std::uint8_t> cks(ck);
    Keys k;
    k.confirm_p = crypto::hmac_sha256(cks.first(kConfirmLen), y_share);
    k.confirm_v = crypto::hmac_sha256(cks.subspan(kConfirmLen), x_share);
    const SecureBytes shared = crypto::hkdf_sha256(k_main.bytes, {}, as_bytes("SharedKey"), kScalarLen);
    std::ranges::copy(shared, k.k_shared.bytes.begin());
    return k;
}

ossl::SecretBnPtr bn_of(const Scalar& s) {
    return secret_bn(s.bytes);
}

/// RFC 9383 requires aborting on an identity result.
Status check_not_identity(const Curve& c, const EC_POINT* z, const EC_POINT* v) {
    if (c.is_identity(z) || c.is_identity(v)) {
        return fail(ErrorKind::Protocol, "SPAKE2+: invalid share (identity result)");
    }
    return {};
}

Result<VerifierReply> respond_impl(const VerifierRecord& rec, const Params& p, ByteView share_p, const Scalar& y) {
    const Curve c;
    auto x_pt = c.decode(share_p);
    if (!x_pt) {
        return fail(x_pt.error());
    }
    auto l_pt = c.decode(rec.L);
    if (!l_pt) {
        return fail(ErrorKind::Invalid, "SPAKE2+ record: invalid L");
    }
    const ossl::SecretBnPtr w0 = bn_of(rec.w0);
    const ossl::SecretBnPtr yb = bn_of(y);
    const ossl::EcPointPtr m = c.fixed(kM);
    const ossl::EcPointPtr n = c.fixed(kN);

    // shareV = y*P + w0*N
    const ossl::EcPointPtr y_share = c.add(c.mul_g(yb.get()).get(), c.mul(n.get(), w0.get()).get());
    // Z = y*(X - w0*M), V = y*L   (h = 1)
    const ossl::EcPointPtr t = c.sub(x_pt->get(), c.mul(m.get(), w0.get()).get());
    const ossl::EcPointPtr z = c.mul(t.get(), yb.get());
    const ossl::EcPointPtr v = c.mul(l_pt->get(), yb.get());
    if (auto ok = check_not_identity(c, z.get(), v.get()); !ok) {
        return fail(ok.error());
    }
    VerifierReply out;
    out.share_v = c.encode(y_share.get());
    Point x_bytes{};
    std::ranges::copy(share_p, x_bytes.begin());
    out.keys = key_schedule(p, x_bytes, out.share_v, c.encode(z.get()), c.encode(v.get()), rec.w0);
    return out;
}

} // namespace

Params keymaker_params(std::string_view device_id) {
    return Params{.context = std::string(kContext), .id_prover = "", .id_verifier = "Teton-" + std::string(device_id)};
}

Result<ProverSecrets> ProverSecrets::from_bytes(ByteView w0, ByteView w1) {
    const Curve c;
    auto a = checked_scalar(c, w0, "w0");
    auto b = checked_scalar(c, w1, "w1");
    if (!a) {
        return fail(a.error());
    }
    if (!b) {
        return fail(b.error());
    }
    return ProverSecrets{.w0 = std::move(*a), .w1 = std::move(*b)};
}

Result<VerifierRecord> VerifierRecord::from_bytes(ByteView w0, ByteView L) {
    const Curve c;
    auto a = checked_scalar(c, w0, "w0");
    if (!a) {
        return fail(a.error());
    }
    if (const auto l = c.decode(L); !l) {
        return fail(ErrorKind::Invalid, "SPAKE2+ record: L is not a valid P-256 point");
    }
    VerifierRecord r;
    r.w0 = std::move(*a);
    std::ranges::copy(L, r.L.begin());
    return r;
}

ProverSecrets derive_secrets(ByteView password, const Params& params, ByteView salt, std::uint32_t iterations) {
    SecureBytes input;
    append_lp(input, password);
    append_lp(input, as_bytes(params.id_prover));
    append_lp(input, as_bytes(params.id_verifier));

    const ossl::KdfPtr kdf = ossl::fetch_kdf("PBKDF2");
    const ossl::KdfCtxPtr kctx(EVP_KDF_CTX_new(kdf.get()));
    if (!kctx) {
        ossl::fatal("EVP_KDF_CTX_new(PBKDF2)");
    }
    std::string digest = "SHA2-256";
    std::uint64_t iter = iterations;
    int pkcs5 = 1; // inputs are fixed by this function: no SP 800-132 caller checks needed
    // NOLINTBEGIN(cppcoreguidelines-pro-type-const-cast): OSSL_PARAM only reads these
    const std::array<OSSL_PARAM, 6> kp{
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, input.data(), input.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, const_cast<std::uint8_t*>(salt.data()), salt.size()),
        OSSL_PARAM_construct_uint64(OSSL_KDF_PARAM_ITER, &iter),
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest.data(), 0),
        OSSL_PARAM_construct_int(OSSL_KDF_PARAM_PKCS5, &pkcs5),
        OSSL_PARAM_construct_end(),
    };
    // NOLINTEND(cppcoreguidelines-pro-type-const-cast)
    SecretArray<80> ws; // w0s || w1s, 40 bytes each (256 + 64 bits, RFC 9383 §3.2)
    if (EVP_KDF_derive(kctx.get(), ws.bytes.data(), ws.bytes.size(), kp.data()) != 1) {
        ossl::fatal("EVP_KDF_derive(PBKDF2)");
    }
    const Curve c;
    const std::span<const std::uint8_t> all(ws.bytes);
    const auto reduce = [&c](ByteView half) {
        const ossl::SecretBnPtr a = secret_bn(half);
        const ossl::SecretBnPtr r(BN_secure_new());
        if (!r || BN_nnmod(r.get(), a.get(), c.order(), c.ctx()) != 1) {
            ossl::fatal("BN_nnmod");
        }
        return to_scalar(r.get());
    };
    return ProverSecrets{.w0 = reduce(all.first(40)), .w1 = reduce(all.subspan(40))};
}

crypto::Hash keymaker_salt(std::string_view device_id) {
    Bytes s(kLabel.begin(), kLabel.end());
    const std::string_view tag = "|spake2plus-salt|";
    s.insert(s.end(), tag.begin(), tag.end());
    s.insert(s.end(), device_id.begin(), device_id.end());
    return crypto::sha256(s);
}

ProverSecrets derive_secrets(const SetupCode& code, std::string_view device_id) {
    return derive_secrets(as_bytes(code.digits()), keymaker_params(device_id), keymaker_salt(device_id), kIterations);
}

VerifierRecord make_record(const ProverSecrets& secrets) {
    const Curve c;
    const ossl::SecretBnPtr w1 = bn_of(secrets.w1);
    VerifierRecord r;
    r.w0 = secrets.w0;
    r.L = c.encode(c.mul_g(w1.get()).get());
    return r;
}

Prover::Prover(ProverSecrets s, Params p, Scalar x) : secrets_(std::move(s)), params_(std::move(p)), x_(std::move(x)) {
    const Curve c;
    const ossl::SecretBnPtr xb = bn_of(x_);
    const ossl::SecretBnPtr w0 = bn_of(secrets_.w0);
    // shareP = x*P + w0*M
    share_p_ = c.encode(c.add(c.mul_g(xb.get()).get(), c.mul(c.fixed(kM).get(), w0.get()).get()).get());
}

Prover Prover::start(const ProverSecrets& secrets, Params params) {
    const Curve c;
    return {secrets, std::move(params), random_scalar(c)};
}

Result<Prover> Prover::start_with_scalar(const ProverSecrets& secrets, Params params, ByteView x) {
    const Curve c;
    auto s = checked_scalar(c, x, "x");
    if (!s) {
        return fail(s.error());
    }
    return Prover(secrets, std::move(params), std::move(*s));
}

Result<Keys> Prover::finish(ByteView share_v) const {
    const Curve c;
    auto y_pt = c.decode(share_v);
    if (!y_pt) {
        return fail(y_pt.error());
    }
    const ossl::SecretBnPtr xb = bn_of(x_);
    const ossl::SecretBnPtr w0 = bn_of(secrets_.w0);
    const ossl::SecretBnPtr w1 = bn_of(secrets_.w1);
    // Z = x*(Y - w0*N), V = w1*(Y - w0*N)   (h = 1)
    const ossl::EcPointPtr t = c.sub(y_pt->get(), c.mul(c.fixed(kN).get(), w0.get()).get());
    const ossl::EcPointPtr z = c.mul(t.get(), xb.get());
    const ossl::EcPointPtr v = c.mul(t.get(), w1.get());
    if (auto ok = check_not_identity(c, z.get(), v.get()); !ok) {
        return fail(ok.error());
    }
    Point y_bytes{};
    std::ranges::copy(share_v, y_bytes.begin());
    return key_schedule(params_, share_p_, y_bytes, c.encode(z.get()), c.encode(v.get()), secrets_.w0);
}

Result<VerifierReply> respond(const VerifierRecord& record, const Params& params, ByteView share_p) {
    const Curve c;
    return respond_impl(record, params, share_p, random_scalar(c));
}

Result<VerifierReply> respond_with_scalar(const VerifierRecord& record, const Params& params, ByteView share_p,
                                          ByteView y) {
    const Curve c;
    auto s = checked_scalar(c, y, "y");
    if (!s) {
        return fail(s.error());
    }
    return respond_impl(record, params, share_p, *s);
}

} // namespace keymaker::spake2plus
