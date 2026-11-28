// The configurator's view of a hostile "device".
//
// First input byte:
//   bit 0 = 0  frames are raw device messages from the very start (M2, M3, ...)
//   bit 0 = 1  replay the reference handshake to Authenticated, optionally send a
//              request (bits 1-2: none / scan / set_wifi / finish), then seal each
//              frame as a valid device record with the reference keys, so the
//              fuzzer reaches the networks / status / result / error parsers and
//              the result-signature check.
#include "common.hpp"
#include "keymaker/configurator.hpp"
#include "keymaker/crypto.hpp"
#include "keymaker/msg.hpp"
#include "keymaker/spake2plus.hpp"

using namespace keymaker;

namespace {

std::pair<configurator::ConfiguratorSession, Bytes> start() {
    // Reference x: M1 equals the reference, so the reference M2/M3 fit.
    static const Bytes x = fuzz::vec("x_hex");
    auto s = configurator::ConfiguratorSession::start(fuzz::anchor(), std::string(fuzz::kDeviceId),
                                                      fuzz::prover_secrets(), fuzz::kNow, x);
    if (!s) {
        fuzz::harness_bug("configurator start");
    }
    return std::move(*s);
}

crypto::Key device_key() {
    crypto::Key k;
    k.bytes = fuzz::vec_array<32>("k_d2c_hex");
    return k;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    static const crypto::Key kd = device_key();
    static const crypto::Hash th = fuzz::vec_array<32>("th_hex");
    static const Bytes m2 = fuzz::vec("m2_b64");
    static const Bytes m3 = fuzz::vec("m3_b64");
    static const Bytes auth_ok = msg::record(1, base64::encode(fuzz::vec("record_d2c_1_iv_hex")),
                                             base64::encode(fuzz::vec("record_d2c_1_ct_b64")));

    const ByteView in = fuzz::input(data, size);
    if (in.empty()) {
        return 0;
    }
    const std::uint8_t flags = in[0];
    auto [cfg, m1] = start();
    const auto frames = fuzz::frames(in.subspan(1));

    if ((flags & 1U) == 0) {
        for (const ByteView f : frames) {
            if (!cfg.handle(f)) {
                break; // any error ends the session
            }
        }
        return 0;
    }

    if (!cfg.handle(m2)) {
        fuzz::harness_bug("reference M2 rejected");
    }
    if (auto m4 = cfg.handle(m3); !m4 || !std::holds_alternative<configurator::SendBytes>(*m4)) {
        fuzz::harness_bug("reference M3 rejected");
    }
    if (auto ok = cfg.handle(auth_ok); !ok || !std::holds_alternative<configurator::Authenticated>(*ok)) {
        fuzz::harness_bug("reference auth_ok rejected");
    }
    switch ((flags >> 1U) & 3U) {
    case 1:
        (void)cfg.request_scan();
        break;
    case 2: {
        WifiCredentials c;
        c.ssid = "StMarys-Devices";
        c.psk = Secret("Wing4-Clinical!");
        (void)cfg.request_set_wifi(c);
        break;
    }
    case 3:
        (void)cfg.request_finish();
        break;
    default:
        break;
    }
    std::uint64_t n = 1;
    for (const ByteView f : frames) {
        ++n;
        // Deterministic IV derived from n: libFuzzer needs reproducible inputs, and a
        // fuzz harness may use the test-only explicit-IV path.
        crypto::RecordIv iv{};
        iv.at(11) = static_cast<std::uint8_t>(n);
        iv.at(10) = static_cast<std::uint8_t>(n >> 8U);
        const Bytes ct = crypto::seal_record_with_iv(kd, crypto::Direction::D2C, n, th, iv, f);
        const Bytes rec = msg::record(n, base64::encode(iv), base64::encode(ct));
        if (!cfg.handle(rec)) {
            break;
        }
    }
    return 0;
}
