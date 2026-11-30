// Protocol constants (docs/PROTOCOL.md §12).
#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace keymaker {

inline constexpr std::uint32_t kProtocolVersion = 1;
/// Domain-separation label mixed into every hash, key and signature.
inline constexpr std::string_view kLabel = "TETON-PROV-v1";
inline constexpr std::size_t kMaxMessage = 8192;
/// Records per direction per session. A provisioning session needs about ten;
/// the limit keeps every key far below the 2^32 random-IV invocations SP 800-38D allows.
inline constexpr std::uint64_t kMaxRecordsPerKey = 1000;
/// Record plaintexts are padded to a multiple of this (PROTOCOL §5), so the
/// ciphertext length does not reveal the length of the credentials inside.
inline constexpr std::size_t kRecordPadBlock = 256;
inline constexpr std::uint32_t kMaxFreeAttempts = 5;
inline constexpr std::uint64_t kLockBaseSecs = 30;
inline constexpr std::uint64_t kLockMaxSecs = 3600;
inline constexpr std::size_t kEpkLen = 65;
/// Prefix of the advertised name: "Teton-<ID>".
inline constexpr std::string_view kNamePrefix = "Teton-";

namespace uuids {
inline constexpr std::string_view kService = "6e5f0001-b2c4-4d1e-9a3f-7465746f6e01";
inline constexpr std::string_view kRx = "6e5f0002-b2c4-4d1e-9a3f-7465746f6e01";
inline constexpr std::string_view kTx = "6e5f0003-b2c4-4d1e-9a3f-7465746f6e01";
inline constexpr std::string_view kInfo = "6e5f0004-b2c4-4d1e-9a3f-7465746f6e01";
} // namespace uuids

/// True if `id` is exactly 6 uppercase hex characters.
bool is_valid_device_id(std::string_view id) noexcept;

} // namespace keymaker
