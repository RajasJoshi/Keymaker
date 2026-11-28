// Chunking (PROTOCOL §2.4): one message <-> ATT-sized chunks.
//   chunk = header(1) || payload    header: 0x40 START, 0x80 FINAL, other bits 0
//   payload length <= ATT_MTU - 3 - 1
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
