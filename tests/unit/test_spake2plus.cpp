// SPAKE2+ against the published RFC 9383 test vector, plus hostile shares.

#include "helpers.hpp"
#include "keymaker/spake2plus.hpp"

#include <gtest/gtest.h>

using namespace keymaker;
using namespace keymaker::test;

namespace {

template <std::size_t N> Bytes to_vec(const std::array<std::uint8_t, N>& a) {
    return {a.begin(), a.end()};
}

// RFC 9383 Appendix C, suite P256-SHA256-HKDF-HMAC-SHA256 (w0/w1 given directly).
spake2plus::Params rfc_params() {
    return {.context = "SPAKE2+-P256-SHA256-HKDF-SHA256-HMAC-SHA256 Test Vectors",
            .id_prover = "client",
            .id_verifier = "server"};
}
constexpr std::string_view kW0 = "bb8e1bbcf3c48f62c08db243652ae55d3e5586053fca77102994f23ad95491b3";
constexpr std::string_view kW1 = "7e945f34d78785b8a3ef44d0df5a1a97d6b3b460409a345ca7830387a74b1dba";
constexpr std::string_view kL = "04eb7c9db3d9a9eb1f8adab81b5794c1f13ae3e225efbe91ea487425854c7fc00f"
                                "00bfedcbd09b2400142d40a14f2064ef31dfaa903b91d1faea7093d835966efd";
constexpr std::string_view kX = "d1232c8e8693d02368976c174e2088851b8365d0d79a9eee709c6a05a2fad539";
constexpr std::string_view kY = "717a72348a182085109c8d3917d6c43d59b224dc6a7fc4f0483232fa6516d8b3";
constexpr std::string_view kShareP = "04ef3bd051bf78a2234ec0df197f7828060fe9856503579bb1733009042c15c0c1"
                                     "de127727f418b5966afadfdd95a6e4591d171056b333dab97a79c7193e341727";
constexpr std::string_view kShareV = "04c0f65da0d11927bdf5d560c69e1d7d939a05b0e88291887d679fcadea75810fb"
                                     "5cc1ca7494db39e82ff2f50665255d76173e09986ab46742c798a9a68437b048";
constexpr std::string_view kConfirmP = "926cc713504b9b4d76c9162ded04b5493e89109f6d89462cd33adc46fda27527";
constexpr std::string_view kConfirmV = "9747bcc4f8fe9f63defee53ac9b07876d907d55047e6ff2def2e7529089d3e68";
constexpr std::string_view kShared = "0c5f8ccd1413423a54f6c1fb26ff01534a87f893779c6e68666d772bfd91f3e7";

spake2plus::ProverSecrets rfc_secrets() {
    return spake2plus::ProverSecrets::from_bytes(unhex(kW0), unhex(kW1)).value();
}

} // namespace

TEST(Spake2Plus, Rfc9383TestVector) {
    const auto secrets = rfc_secrets();
    const auto rec = spake2plus::make_record(secrets);
    EXPECT_EQ(to_vec(rec.L), unhex(kL));

    const auto prover = spake2plus::Prover::start_with_scalar(secrets, rfc_params(), unhex(kX)).value();
    EXPECT_EQ(to_vec(prover.share()), unhex(kShareP));

    const auto reply = spake2plus::respond_with_scalar(rec, rfc_params(), prover.share(), unhex(kY)).value();
    EXPECT_EQ(to_vec(reply.share_v), unhex(kShareV));
    EXPECT_EQ(to_vec(reply.keys.confirm_p), unhex(kConfirmP));
    EXPECT_EQ(to_vec(reply.keys.confirm_v), unhex(kConfirmV));
    EXPECT_EQ(to_vec(reply.keys.k_shared.bytes), unhex(kShared));

    const auto keys = prover.finish(reply.share_v).value();
    EXPECT_EQ(to_vec(keys.confirm_p), unhex(kConfirmP));
    EXPECT_EQ(to_vec(keys.confirm_v), unhex(kConfirmV));
    EXPECT_EQ(to_vec(keys.k_shared.bytes), unhex(kShared));
}

TEST(Spake2Plus, RandomRunsAgreeAndDifferentCodesDoNot) {
    const auto params = spake2plus::keymaker_params("3F9A2C");
    const auto good = spake2plus::derive_secrets(SetupCode::parse(kCode).value(), "3F9A2C");
    const auto bad = spake2plus::derive_secrets(SetupCode::parse("4821390757").value(), "3F9A2C");
    const auto rec = spake2plus::make_record(good);

    const auto p1 = spake2plus::Prover::start(good, params);
    const auto p2 = spake2plus::Prover::start(good, params);
    EXPECT_NE(p1.share(), p2.share()) << "fresh x every run";

    const auto r1 = spake2plus::respond(rec, params, p1.share()).value();
    const auto k1 = p1.finish(r1.share_v).value();
    EXPECT_TRUE(crypto::equal_ct(k1.confirm_v, r1.keys.confirm_v));
    EXPECT_TRUE(crypto::equal_ct(k1.confirm_p, r1.keys.confirm_p));
    EXPECT_EQ(k1.k_shared.bytes, r1.keys.k_shared.bytes);

    // One digit off: neither confirmation matches, and the keys differ.
    const auto pb = spake2plus::Prover::start(bad, params);
    const auto rb = spake2plus::respond(rec, params, pb.share()).value();
    const auto kb = pb.finish(rb.share_v).value();
    EXPECT_FALSE(crypto::equal_ct(kb.confirm_v, rb.keys.confirm_v));
    EXPECT_FALSE(crypto::equal_ct(kb.confirm_p, rb.keys.confirm_p));
    EXPECT_NE(kb.k_shared.bytes, rb.keys.k_shared.bytes);
}

TEST(Spake2Plus, ScryptMatchesRfc7914) {
    // RFC 7914 §12, third vector: the password hashing step on its own.
    const std::string_view pw = "pleaseletmein";
    const std::string_view salt = "SodiumChloride";
    std::array<std::uint8_t, 64> out{};
    crypto::scrypt(as_bytes(pw), as_bytes(salt), {.n = 16384, .r = 8, .p = 1}, out);
    EXPECT_EQ(to_vec(out), unhex("7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2"
                                 "d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887"));
}

TEST(Spake2Plus, TheRecordIsBoundToTheDeviceId) {
    const auto code = SetupCode::parse(kCode).value();
    const auto a = spake2plus::derive_secrets(code, "3F9A2C");
    const auto b = spake2plus::derive_secrets(code, "3F9A2D");
    EXPECT_NE(a.w0.bytes, b.w0.bytes) << "same code on two computes gives unrelated records";
    EXPECT_NE(a.w1.bytes, b.w1.bytes);
}

TEST(Spake2Plus, HostileSharesAreRejected) {
    const auto secrets = rfc_secrets();
    const auto rec = spake2plus::make_record(secrets);
    const auto prover = spake2plus::Prover::start_with_scalar(secrets, rfc_params(), unhex(kX)).value();

    Bytes off_curve = unhex(kShareV);
    off_curve.back() ^= 0x01U;
    Bytes compressed = unhex(kShareV);
    compressed.resize(33);
    compressed.at(0) = 0x02;
    Bytes identity_like(65, 0);
    identity_like.at(0) = 0x04;
    const std::vector<Bytes> bad = {off_curve, compressed, identity_like, Bytes{}, Bytes(65, 0xFF), Bytes{0x00}};
    for (const Bytes& share : bad) {
        EXPECT_FALSE(prover.finish(share).has_value());
        EXPECT_FALSE(spake2plus::respond(rec, rfc_params(), share).has_value());
    }
}

TEST(Spake2Plus, SharesThatCancelTheBlindingAreRejected) {
    // shareP = w0*M makes X - w0*M the identity, so the compute's Z would be the
    // identity; shareV = w0*N does the same on the configurator's side. RFC 9383
    // requires aborting. (Points computed with tests/vectors/spake2plus.py.)
    const Bytes w0_m = unhex("043a04152acf75cc407d2be034241cd0425ac5d85571f009635a0370cdf234ccd6"
                             "202ef6b1062332f92256373f0b0795d3763942e7d1a596652b1dac85c3b0dec5");
    const Bytes w0_n = unhex("048b58955995f4f1a52bb5340107501a94844fc53c4b9fab949c74a3d320144eba"
                             "e45beca1d2b0a7785a5737dc1779bbd5c5619788e05284f4eaa2174f6eec1543");
    const auto secrets = rfc_secrets();
    const auto rec = spake2plus::make_record(secrets);
    const auto r = spake2plus::respond(rec, rfc_params(), w0_m);
    ASSERT_FALSE(r.has_value());
    EXPECT_NE(r.error().message().find("identity"), std::string::npos);
    const auto prover = spake2plus::Prover::start(secrets, rfc_params());
    EXPECT_FALSE(prover.finish(w0_n).has_value());
}

TEST(Spake2Plus, InvalidRecordsAndScalarsAreRefused) {
    Bytes l_identity(65, 0);
    l_identity.at(0) = 0x04;
    EXPECT_FALSE(spake2plus::VerifierRecord::from_bytes(unhex(kW0), l_identity).has_value());
    const Bytes n_order = unhex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
    EXPECT_FALSE(spake2plus::ProverSecrets::from_bytes(n_order, unhex(kW1)).has_value()) << "w0 must be < n";
    EXPECT_FALSE(spake2plus::VerifierRecord::from_bytes(n_order, unhex(kL)).has_value());
    EXPECT_FALSE(spake2plus::Prover::start_with_scalar(rfc_secrets(), rfc_params(), n_order).has_value());
    EXPECT_FALSE(spake2plus::Prover::start_with_scalar(rfc_secrets(), rfc_params(), Bytes(31, 1)).has_value());
}

TEST(Spake2Plus, TheVerifierShareIsFreshEveryRun) {
    // SECURITY_MODEL G6: the compute draws a new y for every session, so two
    // answers to the same M1 share neither the share nor the keys.
    const auto params = spake2plus::keymaker_params("3F9A2C");
    const auto good = spake2plus::derive_secrets(SetupCode::parse(kCode).value(), "3F9A2C");
    const auto rec = spake2plus::make_record(good);
    const auto p = spake2plus::Prover::start(good, params);
    const auto r1 = spake2plus::respond(rec, params, p.share()).value();
    const auto r2 = spake2plus::respond(rec, params, p.share()).value();
    EXPECT_NE(r1.share_v, r2.share_v) << "fresh y every run";
    EXPECT_NE(r1.keys.k_shared.bytes, r2.keys.k_shared.bytes);
}
