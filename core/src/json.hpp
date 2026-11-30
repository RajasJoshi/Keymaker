// Private header: strict JSON handling on top of nlohmann::json.
//
// * Parsing never throws and never quotes input in errors (values could be
//   secrets, e.g. a mistyped password field).
// * A SAX pre-pass rejects nesting deeper than kMaxDepth and duplicate keys,
//   so two implementations can never read the same bytes differently.
// * Output keeps insertion order (ordered_json) so our bytes match the
//   reference implementation exactly.
#pragma once

#include "keymaker/bytes.hpp"
#include "keymaker/error.hpp"

#include <cstdint>
#include <initializer_list>
#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include <string_view>

namespace keymaker::json {

using Value = nlohmann::json;
using Ordered = nlohmann::ordered_json;

inline constexpr std::size_t kMaxDepth = 8;

/// Compact serialisation ("," and ":" separators, no spaces).
Bytes dump(const Ordered& j);
/// Serialise a message containing secrets into wiped memory, then overwrite
/// the secret string values inside `j` itself.
SecureBytes dump_secure(Ordered& j, std::initializer_list<std::string_view> secret_keys);

/// Strict parse of one JSON object. `what` names the message in errors.
Result<Value> parse(ByteView data, std::string_view what);

/// Overwrite a string value in place (after it has been copied into a Secret).
void wipe_string(Value& j, std::string_view key) noexcept;

/// Typed, non-throwing field access. Errors name the field, never its value.
class Object {
  public:
    Object(const Value& j, std::string_view what) noexcept : j_(j), what_(what) {}

    [[nodiscard]] Result<std::string> string(std::string_view key) const;
    [[nodiscard]] Result<std::uint64_t> uint(std::string_view key) const;
    [[nodiscard]] Result<bool> boolean(std::string_view key) const;
    [[nodiscard]] Result<std::optional<std::string>> opt_string(std::string_view key) const;
    [[nodiscard]] Result<std::optional<bool>> opt_boolean(std::string_view key) const;
    [[nodiscard]] Result<std::optional<std::uint64_t>> opt_uint(std::string_view key) const;
    /// Pointer to an array field, or an error if missing / not an array.
    [[nodiscard]] Result<const Value*> array(std::string_view key) const;

  private:
    [[nodiscard]] Error bad(std::string_view key) const;
    [[nodiscard]] const Value* find(std::string_view key) const noexcept;
    const Value& j_;
    std::string_view what_;
};

} // namespace keymaker::json
