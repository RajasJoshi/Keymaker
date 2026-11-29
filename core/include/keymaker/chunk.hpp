// Chunking (PROTOCOL §2.4): one message <-> ATT-sized chunks.
//   chunk = header(1) || payload    header: 0x40 START, 0x80 FINAL, other bits 0
//   payload length <= min(ATT_MTU - 3 - 1, 511): a chunk is at most 512 bytes
#pragma once

#include "keymaker/bytes.hpp"
#include "keymaker/error.hpp"

#include <optional>
#include <vector>

namespace keymaker::chunk {

inline constexpr std::uint8_t kStart = 0x40;
inline constexpr std::uint8_t kFinal = 0x80;
/// Header bits that must be zero (everything except START and FINAL).
inline constexpr std::uint8_t kReservedBits = 0x3F;
static_assert((unsigned{kStart} | unsigned{kFinal} | unsigned{kReservedBits}) == 0xFFU &&
                  (unsigned{kReservedBits} & (unsigned{kStart} | unsigned{kFinal})) == 0U,
              "chunk header bits must partition the byte");
inline constexpr std::size_t kOverhead = 4; // ATT header (3) + our header (1)
inline constexpr std::size_t kMinMtu = 23;  // smallest BLE ATT MTU
/// Largest chunk: an ATT attribute value is at most 512 bytes (Core Vol 3
/// Part F §3.2.9). At MTU 517 the MTU alone would allow 514, and BlueZ cuts
/// such a notification to 512 without an error (Stage 3 hardware test).
inline constexpr std::size_t kMaxChunk = 512;

/// Split `msg` into chunks that each fit one ATT write / notification at `mtu`.
Result<std::vector<Bytes>> split(ByteView msg, std::size_t mtu);

/// Reassembles chunks into messages. One instance per direction per session.
class Reassembler {
  public:
    /// Feed one chunk; returns the complete message when its FINAL chunk arrives.
    Result<std::optional<Bytes>> push(ByteView chunk);
    void reset() noexcept;

  private:
    Bytes buf_;
    bool active_ = false;
};

} // namespace keymaker::chunk
