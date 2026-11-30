// Private header: RAII ownership for OpenSSL objects.
//
// Every OpenSSL object is held by a std::unique_ptr with the matching free
// function, so it is released exactly once on every path (no leaks, no
// double frees). Secret BIGNUMs use BN_clear_free.
#pragma once

#include <cstdlib>
#include <iostream>
#include <limits>
#include <memory>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/param_build.h>
#include <openssl/x509.h>
#include <string>

namespace keymaker::ossl {

template <auto Free> struct Deleter {
    template <class T> void operator()(T* p) const noexcept { Free(p); }
};

using PkeyPtr = std::unique_ptr<EVP_PKEY, Deleter<EVP_PKEY_free>>;
using PkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, Deleter<EVP_PKEY_CTX_free>>;
using MdCtxPtr = std::unique_ptr<EVP_MD_CTX, Deleter<EVP_MD_CTX_free>>;
using CipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, Deleter<EVP_CIPHER_CTX_free>>;
using CipherPtr = std::unique_ptr<EVP_CIPHER, Deleter<EVP_CIPHER_free>>;
using MdPtr = std::unique_ptr<EVP_MD, Deleter<EVP_MD_free>>;
using MacPtr = std::unique_ptr<EVP_MAC, Deleter<EVP_MAC_free>>;
using MacCtxPtr = std::unique_ptr<EVP_MAC_CTX, Deleter<EVP_MAC_CTX_free>>;
using KdfPtr = std::unique_ptr<EVP_KDF, Deleter<EVP_KDF_free>>;
using KdfCtxPtr = std::unique_ptr<EVP_KDF_CTX, Deleter<EVP_KDF_CTX_free>>;
using X509Ptr = std::unique_ptr<X509, Deleter<X509_free>>;
using BioPtr = std::unique_ptr<BIO, Deleter<BIO_free_all>>;
using BnPtr = std::unique_ptr<BIGNUM, Deleter<BN_free>>;
using SecretBnPtr = std::unique_ptr<BIGNUM, Deleter<BN_clear_free>>;
using BnCtxPtr = std::unique_ptr<BN_CTX, Deleter<BN_CTX_free>>;
using EcGroupPtr = std::unique_ptr<EC_GROUP, Deleter<EC_GROUP_free>>;
using EcPointPtr = std::unique_ptr<EC_POINT, Deleter<EC_POINT_clear_free>>;
using ParamBldPtr = std::unique_ptr<OSSL_PARAM_BLD, Deleter<OSSL_PARAM_BLD_free>>;
using ParamPtr = std::unique_ptr<OSSL_PARAM, Deleter<OSSL_PARAM_free>>;

/// Drain OpenSSL's thread-local error queue so stale errors never leak into
/// later calls, returning the first reason string for diagnostics.
inline std::string drain_errors() {
    std::string first;
    unsigned long e = 0;
    while ((e = ERR_get_error()) != 0) {
        if (first.empty()) {
            const char* reason = ERR_reason_error_string(e);
            first = (reason != nullptr) ? reason : "unknown";
        }
    }
    return first;
}

/// The crypto library failed on input that cannot be invalid (out of memory,
/// failed self-test, broken library): stop instead of continuing unsafely.
[[noreturn]] inline void fatal(const char* what) {
    const std::string reason = drain_errors();
    std::cerr << "keymaker: fatal crypto library failure in " << what << " (" << reason << ")\n";
    std::abort();
}

// Explicit fetches: every algorithm is fetched by name from the default library
// context (no legacy EVP_aes_256_gcm() / EVP_sha256() implicit fetches), so the
// system OpenSSL configuration decides which provider serves it.
inline CipherPtr fetch_cipher(const char* name) {
    CipherPtr c(EVP_CIPHER_fetch(nullptr, name, nullptr));
    if (!c) {
        fatal(name);
    }
    return c;
}
inline MdPtr fetch_md(const char* name) {
    MdPtr m(EVP_MD_fetch(nullptr, name, nullptr));
    if (!m) {
        fatal(name);
    }
    return m;
}
inline KdfPtr fetch_kdf(const char* name) {
    KdfPtr k(EVP_KDF_fetch(nullptr, name, nullptr));
    if (!k) {
        fatal(name);
    }
    return k;
}
inline MacPtr fetch_mac(const char* name) {
    MacPtr m(EVP_MAC_fetch(nullptr, name, nullptr));
    if (!m) {
        fatal(name);
    }
    return m;
}

inline int to_int(std::size_t n) {
    if (n > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        fatal("length exceeds int");
    }
    return static_cast<int>(n);
}

} // namespace keymaker::ossl
