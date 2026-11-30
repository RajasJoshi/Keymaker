#include "aead.hpp"

#include "ossl.hpp"

#include <algorithm>
#include <openssl/core_names.h>
#include <span>

namespace keymaker::aead {

namespace {

/// Shared tail of both seal variants: AAD, plaintext, tag.
Bytes encrypt_body(EVP_CIPHER_CTX* ctx, ByteView aad, ByteView plaintext) {
    int len = 0;
    if (EVP_EncryptUpdate(ctx, nullptr, &len, aad.data(), ossl::to_int(aad.size())) != 1) {
        ossl::fatal("EVP_EncryptUpdate(aad)");
    }
    Bytes out(plaintext.size() + kTagLen);
    const std::span<std::uint8_t> buf(out);
    int written = 0;
    if (EVP_EncryptUpdate(ctx, buf.data(), &written, plaintext.data(), ossl::to_int(plaintext.size())) != 1 ||
        written < 0 || EVP_EncryptFinal_ex(ctx, buf.subspan(static_cast<std::size_t>(written)).data(), &len) != 1 ||
        len < 0 || static_cast<std::size_t>(written) + static_cast<std::size_t>(len) != plaintext.size() ||
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, static_cast<int>(kTagLen),
                            buf.subspan(plaintext.size()).data()) != 1) {
        ossl::fatal("EVP_EncryptUpdate/Final");
    }
    return out;
}

void check_key(ByteView key) {
    if (key.size() != kKeyLen) {
        ossl::fatal("AES-256-GCM key length");
    }
}

} // namespace

Sealed seal(ByteView key, ByteView aad, ByteView plaintext) {
    check_key(key);
    const ossl::CipherPtr cipher = ossl::fetch_cipher("AES-256-GCM");
    const ossl::CipherCtxPtr ctx(EVP_CIPHER_CTX_new());
    // Key only, no IV: the provider generates a random 96-bit IV with its DRBG
    // on the first update (OpenSSL "iv_gen_rand").
    if (!ctx || EVP_EncryptInit_ex2(ctx.get(), cipher.get(), key.data(), nullptr, nullptr) != 1) {
        ossl::fatal("EVP_EncryptInit_ex2");
    }
    Sealed s;
    s.ct = encrypt_body(ctx.get(), aad, plaintext);
    std::array<OSSL_PARAM, 2> params{
        OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_UPDATED_IV, s.iv.data(), s.iv.size()),
        OSSL_PARAM_construct_end(),
    };
    if (EVP_CIPHER_CTX_get_params(ctx.get(), params.data()) != 1 || params[0].return_size != kIvLen) {
        ossl::fatal("read generated GCM IV");
    }
    return s;
}

Bytes seal_with_iv(ByteView key, const Iv& iv, ByteView aad, ByteView plaintext) {
    check_key(key);
    const ossl::CipherPtr cipher = ossl::fetch_cipher("AES-256-GCM");
    const ossl::CipherCtxPtr ctx(EVP_CIPHER_CTX_new());
    if (!ctx || EVP_EncryptInit_ex2(ctx.get(), cipher.get(), key.data(), iv.data(), nullptr) != 1) {
        ossl::fatal("EVP_EncryptInit_ex2");
    }
    return encrypt_body(ctx.get(), aad, plaintext);
}

Result<SecureBytes> open(ByteView key, ByteView iv, ByteView aad, ByteView ct_and_tag) {
    check_key(key);
    if (iv.size() != kIvLen || ct_and_tag.size() < kTagLen) {
        return fail(ErrorKind::BadRecord, "failed authentication");
    }
    const ByteView body = ct_and_tag.first(ct_and_tag.size() - kTagLen);
    std::array<std::uint8_t, kTagLen> tag{};
    std::ranges::copy(ct_and_tag.last(kTagLen), tag.begin());

    const ossl::CipherPtr cipher = ossl::fetch_cipher("AES-256-GCM");
    const ossl::CipherCtxPtr ctx(EVP_CIPHER_CTX_new());
    int len = 0;
    if (!ctx || EVP_DecryptInit_ex2(ctx.get(), cipher.get(), key.data(), iv.data(), nullptr) != 1 ||
        EVP_DecryptUpdate(ctx.get(), nullptr, &len, aad.data(), ossl::to_int(aad.size())) != 1) {
        ossl::fatal("EVP_DecryptInit_ex2");
    }
    SecureBytes out(body.size());
    const std::span<std::uint8_t> buf(out);
    int written = 0;
    if (EVP_DecryptUpdate(ctx.get(), buf.data(), &written, body.data(), ossl::to_int(body.size())) != 1 ||
        written < 0 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, static_cast<int>(kTagLen), tag.data()) != 1) {
        ossl::fatal("EVP_DecryptUpdate");
    }
    // The tag is checked here; on failure `out` (unauthenticated) is wiped on return.
    if (EVP_DecryptFinal_ex(ctx.get(), buf.subspan(static_cast<std::size_t>(written)).data(), &len) != 1) {
        ossl::drain_errors();
        return fail(ErrorKind::BadRecord, "failed authentication");
    }
    return out;
}

} // namespace keymaker::aead
