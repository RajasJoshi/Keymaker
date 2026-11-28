// The gateway after a real SPAKE2+ handshake. The harness plays an honest
// configurator (SPAKE2+ Prover, key schedule, AES-GCM), then seals each fuzz
// frame as a valid record, so the fuzzer reaches the request parsers (scan,
// set_wifi, finish) that a raw fuzzer could never get past the AEAD.
//
// First input byte:
//   bit 0  complete the handshake with the correct confirmation (M4) first
//   bit 1  send frames unencrypted (raw) instead of sealing them
#include "common.hpp"
#include "keymaker/crypto.hpp"
#include "keymaker/msg.hpp"
#include "keymaker/spake2plus.hpp"

using namespace keymaker;

namespace {

std::vector<Bytes> sends(const std::vector<device::DeviceEvent>& ev) {
    std::vector<Bytes> out;
    for (const auto& e : ev) {
        if (const auto* s = std::get_if<device::SendEvent>(&e)) {
            out.push_back(s->bytes);
        }
    }
    return out;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    static const Bytes x = fuzz::vec("x_hex");
    static const auto y = [] {
        spake2plus::Scalar s;
        std::ranges::copy(fuzz::vec("y_hex"), s.bytes.begin());
        return s;
    }();
    const ByteView in = fuzz::input(data, size);
    if (in.empty()) {
        return 0;
    }
    const std::uint8_t flags = in[0];

    // Fixed x and y: libFuzzer needs reproducible runs.
    auto prover =
        spake2plus::Prover::start_with_scalar(fuzz::prover_secrets(), spake2plus::keymaker_params(fuzz::kDeviceId), x);
    if (!prover) {
        fuzz::harness_bug("prover");
    }
    device::DeviceSession dev(fuzz::identity(), y);
    fuzz::FuzzStore store;
    const Bytes m1 = msg::client_hello(prover->share());
    const auto hello = sends(dev.handle(m1, store, fuzz::kNow));
    if (hello.size() != 2) {
        fuzz::harness_bug("device did not answer M1 with M2 + M3");
    }
    auto m2 = msg::parse_to_configurator(hello[0]);
    const auto* sh = m2 ? std::get_if<msg::ServerHello>(&*m2) : nullptr;
    if (sh == nullptr) {
        fuzz::harness_bug("M2");
    }
    auto keys = prover->finish(sh->share);
    if (!keys) {
        fuzz::harness_bug("SPAKE2+ finish");
    }
    const Bytes m4 = msg::confirm(keys->confirm_p);
    const crypto::Hash th = crypto::transcript_hash("session", {m1, hello[0], hello[1], m4});
    crypto::SecureChannel chan(crypto::SessionKeys::derive(keys->k_shared, th), th, /*i_am_device=*/false);

    if ((flags & 1U) != 0) {
        (void)dev.handle(m4, store, fuzz::kNow);
        if (!dev.is_authenticated()) {
            fuzz::harness_bug("correct SPAKE2+ confirmation was not accepted");
        }
    }
    for (const ByteView f : fuzz::frames(in.subspan(1))) {
        Bytes m;
        if ((flags & 2U) != 0) {
            m.assign(f.begin(), f.end());
        } else if (auto rec = chan.seal(f)) {
            m = std::move(*rec);
        } else {
            break; // record limit reached
        }
        (void)dev.handle(m, store, fuzz::kNow);
        if (dev.is_closed()) {
            break;
        }
    }
    return 0;
}
