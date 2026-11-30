// Shared helpers for the libFuzzer targets.
//
// Multi-message targets read their input as a sequence of frames:
//     u16be length || bytes   (repeated; a short tail is the last message)
// fuzz/make_seeds.py writes seeds in the same format.
#pragma once

#include "keymaker/base64.hpp"
#include "keymaker/bytes.hpp"
#include "keymaker/cert.hpp"
#include "keymaker/device.hpp"
#include "keymaker/spake2plus.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <nlohmann/json.hpp>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

// libFuzzer entry point (declared so -Wmissing-prototypes is satisfied).
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size);

namespace keymaker::fuzz {

inline constexpr std::uint64_t kNow = 1'800'000'000; // inside the demo certificates' validity
inline constexpr std::string_view kCode = "4821390756";
inline constexpr std::string_view kDeviceId = "3F9A2C";

/// The fuzzer hands us (pointer, length); this is the one place we turn it into a span.
inline ByteView input(const std::uint8_t* data, std::size_t size) noexcept {
#pragma clang unsafe_buffer_usage begin
    return {data, size};
#pragma clang unsafe_buffer_usage end
}

/// A setup failure in the harness itself is a bug, not a finding: stop loudly.
[[noreturn]] inline void harness_bug(std::string_view what) {
    std::cerr << "fuzz harness setup failed: " << what << '\n';
    std::abort();
}

inline std::string read_file(const std::string& rel) {
    std::ifstream f(std::string(KEYMAKER_SOURCE_DIR) + "/" + rel, std::ios::binary);
    if (!f) {
        harness_bug(rel.c_str());
    }
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

inline const cert::TrustAnchor& anchor() {
    static const cert::TrustAnchor a = [] {
        auto r = cert::TrustAnchor::from_pem(read_file("demo/pki/teton-demo-root-ca.crt"));
        if (!r) {
            harness_bug("demo CA");
        }
        return std::move(*r);
    }();
    return a;
}

/// A value from tests/vectors/handshake_v1.json (`*_hex` or `*_b64`).
inline Bytes vec(const std::string& key) {
    static const nlohmann::json v = nlohmann::json::parse(read_file("tests/vectors/handshake_v1.json"));
    const std::string s = v.at(key).get<std::string>();
    if (key.ends_with("_hex")) {
        Bytes out;
        for (std::size_t i = 0; i + 1 < s.size(); i += 2) {
            out.push_back(static_cast<std::uint8_t>(std::stoi(s.substr(i, 2), nullptr, 16)));
        }
        return out;
    }
    auto b = base64::decode(s);
    if (!b) {
        harness_bug(key.c_str());
    }
    return std::move(*b);
}

template <std::size_t N> std::array<std::uint8_t, N> vec_array(const std::string& key) {
    const Bytes b = vec(key);
    if (b.size() != N) {
        harness_bug(key.c_str());
    }
    std::array<std::uint8_t, N> out{};
    std::ranges::copy(b, out.begin());
    return out;
}

/// The vector compute, with the SPAKE2+ record from the reference vectors
/// (no scrypt per run).
inline std::shared_ptr<const device::DeviceIdentity> identity() {
    static const auto id = [] {
        auto rec = spake2plus::VerifierRecord::from_bytes(vec("w0_hex"), vec("L_hex"));
        if (!rec) {
            harness_bug("vector SPAKE2+ record");
        }
        auto r = device::DeviceIdentity::from_pem(kDeviceId, read_file("tests/vectors/vector-device.crt"),
                                                  read_file("tests/vectors/vector-device.key"), std::move(*rec));
        if (!r) {
            harness_bug("vector device identity");
        }
        return *r;
    }();
    return id;
}

/// The configurator's SPAKE2+ secrets for the vector compute (from the vectors).
inline const spake2plus::ProverSecrets& prover_secrets() {
    static const auto s = [] {
        auto r = spake2plus::ProverSecrets::from_bytes(vec("w0_hex"), vec("w1_hex"));
        if (!r) {
            harness_bug("vector SPAKE2+ secrets");
        }
        return std::move(*r);
    }();
    return s;
}

/// Split the input into length-prefixed frames.
inline std::vector<ByteView> frames(ByteView in, std::size_t max_frames = 16) {
    std::vector<ByteView> out;
    while (!in.empty() && out.size() < max_frames) {
        if (in.size() < 2) {
            out.push_back(in);
            break;
        }
        const std::size_t len = (std::size_t{in[0]} << 8U) | in[1];
        in = in.subspan(2);
        const std::size_t n = std::min(len, in.size());
        out.push_back(in.first(n));
        in = in.subspan(n);
    }
    return out;
}

/// A store that never fails, so the lockout logic runs but never blocks forever.
class FuzzStore final : public device::AttemptStore {
  public:
    Result<device::AttemptState> load() override { return state_; }
    keymaker::Status save(const device::AttemptState& s) override {
        state_ = s;
        return {};
    }

  private:
    device::AttemptState state_;
};

} // namespace keymaker::fuzz
