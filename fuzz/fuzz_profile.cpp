// Site profile files. Odd first byte: the rest is an envelope as read from disk.
// Even first byte: the rest is profile *plaintext*, sealed with the right key, so
// the JSON parser behind the AEAD gets fuzzed too.
#include "common.hpp"
#include "keymaker/profile.hpp"

using namespace keymaker;

namespace {
constexpr std::string_view kPass = "fuzz passphrase";
constexpr std::uint32_t kIter = 1; // never use this outside the fuzzer
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const ByteView in = fuzz::input(data, size);
    if (in.empty()) {
        return 0;
    }
    const ByteView rest = in.subspan(1);
    if ((in[0] & 1U) != 0) {
        (void)profile::detail::decrypt_with_iterations(as_chars(rest), kPass, kIter);
        return 0;
    }
    const std::array<std::uint8_t, 16> salt{};
    const std::array<std::uint8_t, 12> nonce{};
    const std::string env = profile::detail::encrypt_bytes_with_iterations(rest, kPass, salt, nonce, kIter);
    if (auto p = profile::detail::decrypt_with_iterations(env, kPass, kIter)) {
        // Whatever we accept must re-encode and decode to the same profile.
        const SecureBytes json = p->to_json();
        const std::string env2 = profile::detail::encrypt_bytes_with_iterations(json, kPass, salt, nonce, kIter);
        auto again = profile::detail::decrypt_with_iterations(env2, kPass, kIter);
        if (!again || !(*again == *p)) {
            std::abort();
        }
    }
    return 0;
}
