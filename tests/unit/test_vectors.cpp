// The C++ core must reproduce tests/vectors/handshake_v1.json byte for byte.
// Those vectors come from an independent Python implementation.

#include "helpers.hpp"
#include "keymaker/chunk.hpp"
#include "keymaker/configurator.hpp"
#include "keymaker/crypto.hpp"
#include "keymaker/label.hpp"
#include "keymaker/msg.hpp"
#include "keymaker/profile.hpp"
#include "keymaker/spake2plus.hpp"

#include <gtest/gtest.h>
#include <variant>

using namespace keymaker;
using namespace keymaker::test;

namespace {
crypto::Hash hash32(const std::string& key) {
    const Bytes b = vbin(key);
    crypto::Hash h{};
    std::copy(b.begin(), b.end(), h.begin());
    return h;
}
crypto::Key key32(const std::string& key) {
    const Bytes b = vbin(key);
    crypto::Key k;
    std::copy(b.begin(), b.end(), k.bytes.begin());
    return k;
}
spake2plus::Scalar scalar32(const std::string& key) {
    const Bytes b = vbin(key);
    spake2plus::Scalar s;
    std::copy(b.begin(), b.end(), s.bytes.begin());
    return s;
}
spake2plus::ProverSecrets vector_secrets() {
    return spake2plus::ProverSecrets::from_bytes(vbin("w0_hex"), vbin("w1_hex")).value();
}
template <std::size_t N> Bytes to_vec(const std::array<std::uint8_t, N>& a) {
    return {a.begin(), a.end()};
}
Bytes from_key(const crypto::Key& k) {
    return {k.bytes.begin(), k.bytes.end()};
}
} // namespace

TEST(Vectors, TranscriptHashes) {
    const Bytes m1 = vbin("m1_b64"), m2 = vbin("m2_b64"), m3 = vbin("m3_b64"), m4 = vbin("m4_b64");
    EXPECT_EQ(crypto::transcript_hash("device-auth", {m1, m2}), hash32("th2_hex"));
    EXPECT_EQ(crypto::transcript_hash("session", {m1, m2, m3, m4}), hash32("th_hex"));
}

TEST(Vectors, Spake2PlusRegistration) {
    const std::string id = vectors().at("device_id").get<std::string>();
    const auto code = SetupCode::parse(vectors().at("setup_code").get<std::string>()).value();
    const auto params = spake2plus::keymaker_params(id);
    EXPECT_EQ(params.context, vectors().at("spake_context").get<std::string>());
    EXPECT_EQ(params.id_prover, vectors().at("spake_id_prover").get<std::string>());
    EXPECT_EQ(params.id_verifier, vectors().at("spake_id_verifier").get<std::string>());
    EXPECT_EQ(spake2plus::kScrypt.n, vectors().at("spake_scrypt_n").get<std::uint64_t>());
    EXPECT_EQ(spake2plus::kScrypt.r, vectors().at("spake_scrypt_r").get<std::uint32_t>());
    EXPECT_EQ(spake2plus::kScrypt.p, vectors().at("spake_scrypt_p").get<std::uint32_t>());
    EXPECT_EQ(to_vec(spake2plus::keymaker_salt(id)), vbin("spake_salt_hex"));

    const auto secrets = spake2plus::derive_secrets(code, id);
    EXPECT_EQ(to_vec(secrets.w0.bytes), vbin("w0_hex"));
    EXPECT_EQ(to_vec(secrets.w1.bytes), vbin("w1_hex"));
    const auto rec = spake2plus::make_record(secrets);
    EXPECT_EQ(to_vec(rec.L), vbin("L_hex"));
    EXPECT_EQ(to_vec(rec.w0.bytes), vbin("w0_hex"));
}

TEST(Vectors, Spake2PlusExchange) {
    const std::string id = vectors().at("device_id").get<std::string>();
    const auto params = spake2plus::keymaker_params(id);
    const auto prover = spake2plus::Prover::start_with_scalar(vector_secrets(), params, vbin("x_hex")).value();
    EXPECT_EQ(to_vec(prover.share()), vbin("share_p_hex"));

    const auto rec = spake2plus::VerifierRecord::from_bytes(vbin("w0_hex"), vbin("L_hex")).value();
    const auto reply = spake2plus::respond_with_scalar(rec, params, prover.share(), vbin("y_hex")).value();
    EXPECT_EQ(to_vec(reply.share_v), vbin("share_v_hex"));
    EXPECT_EQ(to_vec(reply.keys.confirm_v), vbin("confirm_v_hex"));
    EXPECT_EQ(to_vec(reply.keys.confirm_p), vbin("confirm_p_hex"));
    EXPECT_EQ(to_vec(reply.keys.k_shared.bytes), vbin("k_shared_hex"));

    const auto keys = prover.finish(reply.share_v).value();
    EXPECT_EQ(to_vec(keys.confirm_v), vbin("confirm_v_hex"));
    EXPECT_EQ(to_vec(keys.confirm_p), vbin("confirm_p_hex"));
    EXPECT_EQ(to_vec(keys.k_shared.bytes), vbin("k_shared_hex"));
}

TEST(Vectors, SessionKeySchedule) {
    const auto keys = crypto::SessionKeys::derive(key32("k_shared_hex"), hash32("th_hex"));
    EXPECT_EQ(from_key(keys.c2d), vbin("k_c2d_hex"));
    EXPECT_EQ(from_key(keys.d2c), vbin("k_d2c_hex"));
}

TEST(Vectors, EncryptedRecords) {
    const auto th = hash32("th_hex");
    const auto kc = key32("k_c2d_hex"), kd = key32("k_d2c_hex");
    struct Case {
        const crypto::Key* key;
        crypto::Direction dir;
        std::uint64_t n;
        const char* pt;
        const char* iv;
        const char* ct;
    };
    for (const Case& c :
         {Case{&kd, crypto::Direction::D2C, 1, "auth_ok_plaintext_b64", "record_d2c_1_iv_hex", "record_d2c_1_ct_b64"},
          Case{&kc, crypto::Direction::C2D, 1, "set_wifi_plaintext_b64", "record_c2d_1_iv_hex",
               "record_c2d_1_ct_b64"}}) {
        crypto::RecordIv iv{};
        const Bytes ivb = vbin(c.iv);
        ASSERT_EQ(ivb.size(), iv.size());
        std::ranges::copy(ivb, iv.begin());
        EXPECT_EQ(crypto::seal_record_with_iv(*c.key, c.dir, c.n, th, iv, vbin(c.pt)), vbin(c.ct)) << c.ct;
        const auto pt = crypto::open_record(*c.key, c.dir, c.n, th, iv, vbin(c.ct)).value();
        EXPECT_EQ(Bytes(pt.begin(), pt.end()), vbin(c.pt));
    }
}

TEST(Vectors, RecordPadding) {
    ASSERT_EQ(vectors().at("record_pad_block").get<std::size_t>(), kRecordPadBlock);
    const auto padded = crypto::pad_record(vbin("set_wifi_plaintext_b64"));
    EXPECT_EQ(Bytes(padded.begin(), padded.end()), vbin("set_wifi_padded_b64"));
    const auto inner = crypto::unpad_record(vbin("set_wifi_padded_b64")).value();
    EXPECT_EQ(Bytes(inner.begin(), inner.end()), vbin("set_wifi_plaintext_b64"));
}

TEST(Vectors, Chunking) {
    struct Case {
        const char* msg;
        std::size_t mtu;
        const char* key;
    };
    for (const Case& c : {Case{"m2_b64", 23, "chunks_m2_mtu23_b64"}, Case{"m2_b64", 185, "chunks_m2_mtu185_b64"},
                          Case{"m1_b64", 517, "chunks_m1_mtu517_b64"}, Case{"m2_b64", 517, "chunks_m2_mtu517_b64"}}) {
        std::vector<Bytes> expected;
        for (const auto& e : vectors().at(c.key)) {
            expected.push_back(unb64(e.get<std::string>()));
        }
        const auto got = chunk::split(vbin(c.msg), c.mtu).value();
        EXPECT_EQ(got, expected) << c.key;
        chunk::Reassembler r;
        std::vector<Bytes> out;
        for (const Bytes& piece : got) {
            if (auto m = r.push(piece).value()) {
                out.push_back(*m);
            }
        }
        EXPECT_EQ(out, std::vector<Bytes>{vbin(c.msg)});
    }
}

TEST(Vectors, DeviceCertificateAndSignatures) {
    const auto a = cert::TrustAnchor::from_der(vbin("ca_cert_der_b64")).value();
    const auto dev = cert::verify_device_cert(a, vbin("device_cert_der_b64"), "3F9A2C", "3F9A2C", kNow).value();
    EXPECT_EQ(dev.device_id, "3F9A2C");
    EXPECT_EQ(dev.serial_hex, "7e7e0001");
    const auto m3 = nlohmann::json::parse(as_chars(vbin("m3_b64")));
    const Bytes sig = unb64(m3.at("sig").get<std::string>());
    EXPECT_TRUE(crypto::verify(dev.key, hash32("th2_hex"), sig));
    EXPECT_FALSE(crypto::verify(dev.key, hash32("th_hex"), sig));
    const auto digest = crypto::result_digest(hash32("th_hex"), vbin("result_body_b64"));
    EXPECT_EQ(digest, hash32("result_digest_hex"));
    EXPECT_TRUE(crypto::verify(dev.key, digest, vbin("result_sig_b64")));
}

TEST(Vectors, SiteProfile) {
    const std::string pass = vectors().at("site_profile_passphrase").get<std::string>();
    const std::string envelope = vectors().at("site_profile_envelope").get<std::string>();
    const Bytes blob = unb64(std::string_view(envelope).substr(profile::kPrefix.size()));
    std::array<std::uint8_t, 16> salt{};
    std::array<std::uint8_t, 12> nonce{};
    std::copy_n(blob.begin(), 16, salt.begin());
    std::copy_n(blob.begin() + 16, 12, nonce.begin());
    EXPECT_EQ(vectors().at("site_profile_iterations").get<std::uint32_t>(), profile::kIterations);
    const auto key = profile::derive_key(pass, salt, profile::kIterations).value();
    EXPECT_EQ(Bytes(key.bytes.begin(), key.bytes.end()), vbin("site_profile_key_hex"));
    const Bytes plain = vbin("site_profile_plaintext_b64");
    EXPECT_EQ(profile::encrypt_bytes(plain, pass, salt, nonce).value(), envelope);
    const auto p = profile::decrypt(envelope, pass).value();
    EXPECT_EQ(p.ssid, "StMarys-Devices");
    EXPECT_EQ(p.psk.view(), "Wing4-Clinical!");
    EXPECT_EQ(p.country, std::optional<std::string>("US"));
    const SecureBytes ours = p.to_json(); // C++ serialises exactly like the reference
    EXPECT_EQ(Bytes(ours.begin(), ours.end()), plain);
}

TEST(Vectors, Label) {
    const auto l = Label::parse(vectors().at("label_qr").get<std::string>()).value();
    EXPECT_EQ(l.device_id, "3F9A2C");
    EXPECT_EQ(l.setup_code.digits(), vectors().at("setup_code").get<std::string>());
    EXPECT_EQ(l.to_qr_string(), vectors().at("label_qr").get<std::string>());
}

// Driving the real state machines with the vector scalars reproduces the
// reference M1 and M2, and, given the reference M2/M3, the configurator emits
// exactly the reference M4. (M3 holds a randomized ECDSA signature, so the
// compute's own M3 differs from the reference in that field only.)
TEST(Vectors, StateMachinesReproduceWireBytes) {
    auto start = configurator::ConfiguratorSession::start(anchor(), "3F9A2C", vector_secrets(), kNow, vbin("x_hex"));
    auto& [cfg, m1] = start.value();
    EXPECT_EQ(m1, vbin("m1_b64"));

    device::DeviceSession dev(genuine(), scalar32("y_hex"));
    device::MemoryAttemptStore store;
    const auto events = dev.handle(m1, store, kNow);
    ASSERT_EQ(events.size(), 2U);
    EXPECT_EQ(std::get<device::SendEvent>(events.at(0)).bytes, vbin("m2_b64"));
    const auto m3 = nlohmann::json::parse(as_chars(std::get<device::SendEvent>(events.at(1)).bytes));
    EXPECT_EQ(unb64(m3.at("confirm").get<std::string>()), vbin("confirm_v_hex"));

    EXPECT_TRUE(std::holds_alternative<configurator::Pending>(cfg.handle(vbin("m2_b64")).value()));
    const auto ev = cfg.handle(vbin("m3_b64")).value();
    EXPECT_EQ(std::get<configurator::SendBytes>(ev).bytes, vbin("m4_b64"));

    // The compute accepts the reference confirmation and opens the channel.
    const auto after = dev.handle(vbin("m4_b64"), store, kNow);
    ASSERT_EQ(after.size(), 1U);
    EXPECT_TRUE(dev.is_authenticated());
    EXPECT_EQ(store.state.failures, 0U);
}

TEST(Vectors, SetWifiMessageMatchesThePythonReference) {
    // The bytes the configurator seals (PROTOCOL §7.2), byte for byte.
    const WifiCredentials wpa2{"StMarys-Devices", Secret("Wing4-Clinical!"), Security::Wpa2, false, std::string("US")};
    const SecureBytes a = msg::inner_set_wifi(wpa2);
    EXPECT_EQ(Bytes(a.begin(), a.end()), vbin("set_wifi_plaintext_b64"));
    auto parsed = msg::parse_inner(vbin("set_wifi_plaintext_b64")).value();
    EXPECT_EQ(std::get<msg::SetWifi>(parsed).creds.psk.view(), "Wing4-Clinical!");
}
