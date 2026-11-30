// Text parsers a technician or a file can feed us: base64, label QR, setup code;
// plus the record-padding parser, which sees decrypted bytes from an authenticated peer.
#include "common.hpp"
#include "keymaker/base64.hpp"
#include "keymaker/crypto.hpp"
#include "keymaker/label.hpp"

#include <algorithm>

using namespace keymaker;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::string_view text = as_chars(fuzz::input(data, size));

    // Strict base64: anything accepted must re-encode to exactly the same text.
    if (auto b = base64::decode(text); b && base64::encode(*b) != text) {
        std::abort();
    }
    // Labels: anything accepted must survive a round trip.
    if (auto l = Label::parse(text)) {
        auto again = Label::parse(l->to_qr_string());
        if (!again || again->device_id != l->device_id || !(again->setup_code == l->setup_code)) {
            std::abort();
        }
    }
    if (auto c = SetupCode::parse(text); c && c->digits().size() != kSetupCodeDigits) {
        std::abort();
    }
    // Record padding: anything accepted must re-pad to exactly the same bytes.
    const ByteView raw = fuzz::input(data, size);
    if (auto m = crypto::unpad_record(raw)) {
        const auto again = crypto::pad_record(*m);
        if (!std::ranges::equal(again, raw)) {
            std::abort();
        }
    }
    return 0;
}
