#include "keymaker/chunk.hpp"

#include "keymaker/constants.hpp"

#include <algorithm>
#include <string>
#include <utility>

namespace keymaker::chunk {

Result<std::vector<Bytes>> split(ByteView msg, std::size_t mtu) {
    if (mtu < kMinMtu) {
        return fail(ErrorKind::Invalid, "ATT MTU " + std::to_string(mtu) + " below minimum 23");
    }
    if (msg.size() > kMaxMessage) {
        return fail(ErrorKind::Invalid, "message larger than 8192 bytes");
    }
    const std::size_t size = std::min(mtu - kOverhead, kMaxChunk - 1); // PROTOCOL §2.4
    std::vector<Bytes> out;
    std::size_t offset = 0;
    // At least one chunk, even for an empty message.
    for (bool first = true; first || offset < msg.size(); first = false) {
        const std::size_t n = std::min(size, msg.size() - offset);
        std::uint8_t header = 0;
        if (offset == 0) {
            header |= kStart;
        }
        if (offset + n == msg.size()) {
            header |= kFinal;
        }
        Bytes c;
        c.reserve(n + 1);
        c.push_back(header);
        const ByteView piece = msg.subspan(offset, n);
        c.insert(c.end(), piece.begin(), piece.end());
        out.push_back(std::move(c));
        offset += n;
    }
    return out;
}

Result<std::optional<Bytes>> Reassembler::push(ByteView chunk) {
    if (chunk.empty()) {
        return fail(ErrorKind::Protocol, "empty chunk");
    }
    const std::uint8_t header = chunk.front();
    const ByteView payload = chunk.subspan(1);
    if ((header & kReservedBits) != 0) {
        reset();
        return fail(ErrorKind::Protocol, "reserved chunk header bits set");
    }
    if ((header & kStart) != 0) {
        buf_.clear();
        active_ = true;
    } else if (!active_) {
        return fail(ErrorKind::Protocol, "continuation chunk without a START chunk");
    }
    if (buf_.size() + payload.size() > kMaxMessage) {
        reset();
        return fail(ErrorKind::Protocol, "message larger than 8192 bytes");
    }
    buf_.insert(buf_.end(), payload.begin(), payload.end());
    if ((header & kFinal) != 0) {
        active_ = false;
        return std::optional<Bytes>(std::exchange(buf_, Bytes{}));
    }
    return std::optional<Bytes>{};
}

void Reassembler::reset() noexcept {
    buf_.clear();
    active_ = false;
}

} // namespace keymaker::chunk
