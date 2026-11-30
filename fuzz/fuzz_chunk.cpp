// Chunk framing: arbitrary chunks into the reassembler, plus a split/reassemble
// round trip that must always give back the original message.
#include "common.hpp"
#include "keymaker/chunk.hpp"
#include "keymaker/constants.hpp"

using namespace keymaker;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const ByteView in = fuzz::input(data, size);

    // 1. Hostile chunks.
    chunk::Reassembler r;
    for (const ByteView c : fuzz::frames(in, 64)) {
        if (auto m = r.push(c); m && m->has_value() && (*m)->size() > kMaxMessage) {
            std::abort(); // a reassembled message must never exceed the limit
        }
    }

    // 2. Round trip: first byte picks the MTU, the rest is the message.
    if (in.empty()) {
        return 0;
    }
    const std::size_t mtu = 23 + in[0] * 2U; // 23 .. 533
    const ByteView msg = in.subspan(1);
    auto chunks = chunk::split(msg, mtu);
    if (!chunks) {
        return 0; // too large: rejected, fine
    }
    chunk::Reassembler rr;
    std::optional<Bytes> out;
    for (const Bytes& c : *chunks) {
        if (c.size() > mtu - 3) {
            std::abort(); // chunk does not fit the ATT payload
        }
        auto m = rr.push(c);
        if (!m) {
            std::abort();
        }
        if (m->has_value()) {
            out = std::move(*m);
        }
    }
    if (!out || !std::ranges::equal(*out, msg)) {
        std::abort();
    }
    return 0;
}
