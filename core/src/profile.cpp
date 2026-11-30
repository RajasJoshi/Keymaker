#include "keymaker/profile.hpp"

#include "aead.hpp"
#include "json.hpp"
#include "keymaker/base64.hpp"
#include "keymaker/crypto.hpp"
#include "ossl.hpp"

#include <openssl/core_names.h>
#include <openssl/evp.h>

namespace keymaker::profile {

namespace {

constexpr std::string_view kAad = "TETON-PROFILE-v1";

const std::string_view kUndecryptable = "site profile could not be decrypted (wrong passphrase or damaged file)";

/// PBKDF2 through the EVP_KDF interface. `sp800_132_checks` turns on OpenSSL's
/// lower-bound checks ("pkcs5" = 0); only the fuzz-only paths turn them off.
Result<SecretArray<32>> pbkdf2(std::string_view passphrase, ByteView salt, std::uint32_t iterations,
                               bool sp800_132_checks) {
    const ossl::KdfPtr kdf = ossl::fetch_kdf("PBKDF2");
    const ossl::KdfCtxPtr ctx(EVP_KDF_CTX_new(kdf.get()));
    if (!ctx) {
        ossl::fatal("EVP_KDF_CTX_new(PBKDF2)");
    }
    std::string digest = "SHA2-256";
    std::uint64_t iter = iterations;
    int pkcs5 = sp800_132_checks ? 0 : 1;
    // OSSL_PARAM_construct_* take non-const pointers but only read them.
    // NOLINTBEGIN(cppcoreguidelines-pro-type-const-cast)
    const std::array<OSSL_PARAM, 6> params{
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, const_cast<char*>(passphrase.data()),
                                          passphrase.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, const_cast<std::uint8_t*>(salt.data()), salt.size()),
        OSSL_PARAM_construct_uint64(OSSL_KDF_PARAM_ITER, &iter),
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest.data(), 0),
        OSSL_PARAM_construct_int(OSSL_KDF_PARAM_PKCS5, &pkcs5),
        OSSL_PARAM_construct_end(),
    };
    // NOLINTEND(cppcoreguidelines-pro-type-const-cast)
    SecretArray<32> key;
    if (EVP_KDF_derive(ctx.get(), key.bytes.data(), key.bytes.size(), params.data()) != 1) {
        // Below the SP 800-132 / provider limits: a caller error, not a
        // library failure.
        ossl::drain_errors();
        return fail(ErrorKind::Invalid, "passphrase, salt or iteration count below the PBKDF2 minimums");
    }
    return key;
}

std::string envelope(const std::array<std::uint8_t, 16>& salt, ByteView iv, ByteView ct) {
    Bytes blob(salt.begin(), salt.end());
    blob.insert(blob.end(), iv.begin(), iv.end());
    blob.insert(blob.end(), ct.begin(), ct.end());
    return std::string(kPrefix) + base64::encode(blob);
}

Result<SiteProfile> from_json(SecureBytes& plaintext) {
    auto parsed = json::parse(plaintext, "site profile");
    if (!parsed) {
        return fail(ErrorKind::ProfileDecrypt, std::string(kUndecryptable));
    }
    json::Value& j = *parsed;
    const json::Object o(j, "site profile");
    auto v = o.uint("v");
    auto name = o.string("name");
    auto ssid = o.string("ssid");
    auto security = o.string("security");
    auto hidden = o.opt_boolean("hidden");
    auto country = o.opt_string("country");
    const bool psk_ok = j.contains("psk") && j.at("psk").is_string();
    if (!v || !name || !ssid || !security || !hidden || !country || !psk_ok) {
        json::wipe_string(j, "psk");
        return fail(ErrorKind::ProfileDecrypt, std::string(kUndecryptable));
    }
    if (*v != 1) {
        json::wipe_string(j, "psk");
        return fail(ErrorKind::Invalid, "unsupported site profile version " + std::to_string(*v));
    }
    const auto sec = security_from_string(*security);
    if (!sec) {
        json::wipe_string(j, "psk");
        return fail(ErrorKind::ProfileDecrypt, std::string(kUndecryptable));
    }
    SiteProfile p;
    p.v = 1;
    p.name = std::move(*name);
    p.ssid = std::move(*ssid);
    p.security = *sec;
    p.psk = Secret(j.at("psk").get_ref<const std::string&>());
    p.hidden = hidden->value_or(false);
    p.country = std::move(*country);
    json::wipe_string(j, "psk");
    return p;
}

} // namespace

Result<WifiCredentials> SiteProfile::credentials() const {
    WifiCredentials c{.ssid = ssid, .psk = psk, .security = security, .hidden = hidden, .country = country};
    if (auto ok = c.validate(); !ok) {
        return fail(ok.error());
    }
    return c;
}

SecureBytes SiteProfile::to_json() const {
    json::Ordered j;
    j["v"] = v;
    j["name"] = name;
    j["ssid"] = ssid;
    j["security"] = std::string(to_string(security));
    j["psk"] = psk.view(); // built straight into the JSON value: no std::string temporary left on the stack
    j["hidden"] = hidden;
    if (country) {
        j["country"] = *country;
    }
    return json::dump_secure(j, {"psk"});
}

Result<SecretArray<32>> derive_key(std::string_view passphrase, ByteView salt, std::uint32_t iterations) {
    return pbkdf2(passphrase, salt, iterations, true);
}

Result<std::string> encrypt_bytes(ByteView plaintext, std::string_view passphrase,
                                  const std::array<std::uint8_t, 16>& salt, const std::array<std::uint8_t, 12>& iv) {
    auto key = pbkdf2(passphrase, salt, kIterations, true);
    if (!key) {
        return fail(key.error());
    }
    return envelope(salt, iv, aead::seal_with_iv(key->bytes, iv, as_bytes(kAad), plaintext));
}

std::string detail::encrypt_bytes_with_iterations(ByteView plaintext, std::string_view passphrase,
                                                  const std::array<std::uint8_t, 16>& salt,
                                                  const std::array<std::uint8_t, 12>& iv, std::uint32_t iterations) {
    auto key = pbkdf2(passphrase, salt, iterations, false);
    if (!key) {
        ossl::fatal("PBKDF2 (fuzz path)");
    }
    return envelope(salt, iv, aead::seal_with_iv(key->bytes, iv, as_bytes(kAad), plaintext));
}

Result<std::string> encrypt(const SiteProfile& profile, std::string_view passphrase) {
    if (auto c = profile.credentials(); !c) {
        return fail(c.error()); // never write an unusable profile
    }
    if (passphrase.size() < kMinPassphraseLen) {
        return fail(ErrorKind::Invalid,
                    "site profile passphrase must be at least " + std::to_string(kMinPassphraseLen) + " characters");
    }
    std::array<std::uint8_t, 16> salt{};
    crypto::os_random(salt); // salt is public, any source of randomness will do
    auto key = pbkdf2(passphrase, salt, kIterations, true);
    if (!key) {
        return fail(key.error());
    }
    const SecureBytes json = profile.to_json();
    const aead::Sealed sealed = aead::seal(key->bytes, as_bytes(kAad), json); // IV made by OpenSSL
    return envelope(salt, sealed.iv, sealed.ct);
}

namespace {

Result<SiteProfile> decrypt_impl(std::string_view text, std::string_view passphrase, std::uint32_t iterations,
                                 bool sp800_132_checks) {
    std::string_view body = text;
    while (!body.empty() && (body.back() == '\n' || body.back() == '\r' || body.back() == ' ')) {
        body.remove_suffix(1);
    }
    while (!body.empty() && (body.front() == '\n' || body.front() == '\r' || body.front() == ' ')) {
        body.remove_prefix(1);
    }
    if (!body.starts_with(kPrefix)) {
        return fail(ErrorKind::Invalid, "not a Keymaker site profile");
    }
    body.remove_prefix(kPrefix.size());
    auto blob = base64::decode(body);
    if (!blob || blob->size() < 16 + aead::kIvLen + aead::kTagLen) {
        return fail(ErrorKind::ProfileDecrypt, std::string(kUndecryptable));
    }
    const ByteView all(*blob);
    auto key = pbkdf2(passphrase, all.first(16), iterations, sp800_132_checks);
    if (!key) {
        return fail(ErrorKind::ProfileDecrypt, std::string(kUndecryptable));
    }
    auto pt = aead::open(key->bytes, all.subspan(16, aead::kIvLen), as_bytes(kAad), all.subspan(16 + aead::kIvLen));
    if (!pt) {
        return fail(ErrorKind::ProfileDecrypt, std::string(kUndecryptable));
    }
    return from_json(*pt);
}

} // namespace

Result<SiteProfile> detail::decrypt_with_iterations(std::string_view envelope, std::string_view passphrase,
                                                    std::uint32_t iterations) {
    return decrypt_impl(envelope, passphrase, iterations, false);
}

Result<SiteProfile> decrypt(std::string_view envelope, std::string_view passphrase) {
    return decrypt_impl(envelope, passphrase, kIterations, true);
}

} // namespace keymaker::profile
