#include "keymaker/bytes.hpp"

#include "keymaker/constants.hpp"

#include <algorithm>
#include <openssl/crypto.h>
#include <string>

namespace keymaker {

void secure_wipe(void* ptr, std::size_t len) noexcept {
    if (ptr != nullptr && len != 0) {
        OPENSSL_cleanse(ptr, len);
    }
}

std::string to_hex(ByteView data) {
    static constexpr std::string_view kDigits = "0123456789abcdef";
    std::string out;
    out.reserve(data.size() * 2);
    for (const std::uint8_t b : data) {
        out.push_back(kDigits.at(b >> 4U));
        out.push_back(kDigits.at(b & 0x0FU));
    }
    return out;
}

bool is_valid_device_id(std::string_view id) noexcept {
    return id.size() == 6 &&
           std::ranges::all_of(id, [](char c) { return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F'); });
}

} // namespace keymaker
