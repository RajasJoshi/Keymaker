// Strict standard Base64 (RFC 4648 §4, with padding). Decoding rejects any
// non-alphabet character, wrong padding and non-canonical trailing bits, so a
// value has exactly one valid encoding.
#pragma once

#include "keymaker/bytes.hpp"
#include "keymaker/error.hpp"

#include <string>
#include <string_view>

namespace keymaker::base64 {

std::string encode(ByteView data);
Result<Bytes> decode(std::string_view text);

} // namespace keymaker::base64
