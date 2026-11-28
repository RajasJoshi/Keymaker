#include "keymaker/base64.hpp"

#include <array>
#include <cstdint>

namespace keymaker::base64 {

namespace {

constexpr std::string_view kAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
constexpr std::uint8_t kInvalid = 0xFF;

constexpr std::array<std::uint8_t, 256> make_table() {
    std::array<std::uint8_t, 256> t{};
    t.fill(kInvalid);
    for (std::size_t i = 0; i < kAlphabet.size(); ++i) {
        t.at(static_cast<std::uint8_t>(kAlphabet.at(i))) = static_cast<std::uint8_t>(i);
    }
    return t;
}
constexpr std::array<std::uint8_t, 256> kTable = make_table();

} // namespace

std::string encode(ByteView data) {
    std::string out;
    out.reserve(((data.size() + 2) / 3) * 4);
    std::size_t i = 0;
    for (; i + 3 <= data.size(); i += 3) {
        const std::uint32_t v = (std::uint32_t{data[i]} << 16U) | (std::uint32_t{data[i + 1]} << 8U) | data[i + 2];
        out.push_back(kAlphabet.at((v >> 18U) & 0x3FU));
        out.push_back(kAlphabet.at((v >> 12U) & 0x3FU));
        out.push_back(kAlphabet.at((v >> 6U) & 0x3FU));
        out.push_back(kAlphabet.at(v & 0x3FU));
    }
    const std::size_t rest = data.size() - i;
    if (rest == 1) {
        const std::uint32_t v = std::uint32_t{data[i]} << 16U;
        out.push_back(kAlphabet.at((v >> 18U) & 0x3FU));
        out.push_back(kAlphabet.at((v >> 12U) & 0x3FU));
        out.append("==");
    } else if (rest == 2) {
        const std::uint32_t v = (std::uint32_t{data[i]} << 16U) | (std::uint32_t{data[i + 1]} << 8U);
        out.push_back(kAlphabet.at((v >> 18U) & 0x3FU));
        out.push_back(kAlphabet.at((v >> 12U) & 0x3FU));
        out.push_back(kAlphabet.at((v >> 6U) & 0x3FU));
        out.push_back('=');
    }
    return out;
}

Result<Bytes> decode(std::string_view text) {
    if (text.size() % 4 != 0) {
        return fail(ErrorKind::Protocol, "invalid base64 length");
    }
    std::size_t pad = 0;
    if (!text.empty() && text.back() == '=') {
        pad = (text.size() >= 2 && text.at(text.size() - 2) == '=') ? 2 : 1;
    }
    Bytes out;
    out.reserve((text.size() / 4) * 3);
    for (std::size_t i = 0; i < text.size(); i += 4) {
        const bool last = (i + 4 == text.size());
        std::array<std::uint8_t, 4> q{};
        for (std::size_t j = 0; j < 4; ++j) {
            const char c = text.at(i + j);
            if (c == '=') {
                // '=' only allowed as trailing padding in the last quantum.
                if (!last || j < 4 - pad) {
                    return fail(ErrorKind::Protocol, "invalid base64 padding");
                }
                q.at(j) = 0;
                continue;
            }
            const std::uint8_t v = kTable.at(static_cast<std::uint8_t>(c));
            if (v == kInvalid) {
                return fail(ErrorKind::Protocol, "invalid base64 character");
            }
            q.at(j) = v;
        }
        const std::uint32_t v = (std::uint32_t{q[0]} << 18U) | (std::uint32_t{q[1]} << 12U) |
                                (std::uint32_t{q[2]} << 6U) | std::uint32_t{q[3]};
        out.push_back(static_cast<std::uint8_t>(v >> 16U));
        if (!last || pad != 2) {
            out.push_back(static_cast<std::uint8_t>(v >> 8U));
        }
        if (!last || pad < 1) {
            out.push_back(static_cast<std::uint8_t>(v));
        }
        // Canonical form: the bits dropped by padding must be zero.
        if (last && pad == 1 && (q[2] & 0x03U) != 0) {
            return fail(ErrorKind::Protocol, "non-canonical base64");
        }
        if (last && pad == 2 && (q[1] & 0x0FU) != 0) {
            return fail(ErrorKind::Protocol, "non-canonical base64");
        }
    }
    return out;
}

} // namespace keymaker::base64
