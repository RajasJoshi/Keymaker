// The device label: TETON:1;ID=3F9A2C;CODE=12345678;  (PROTOCOL §10)
#pragma once

#include "keymaker/bytes.hpp"
#include "keymaker/error.hpp"

#include <string>
#include <string_view>

namespace keymaker {

/// The 8-digit setup code, separators removed. Stored as a Secret.
class SetupCode {
  public:
    /// Accepts 12345678, 1234-5678, 1234 5678.
    static Result<SetupCode> parse(std::string_view text);

    [[nodiscard]] std::string_view digits() const noexcept { return digits_.view(); }
    /// "1234-5678", for labels.
    [[nodiscard]] std::string formatted() const;
    bool operator==(const SetupCode&) const = default;

  private:
    explicit SetupCode(Secret digits) : digits_(std::move(digits)) {}
    Secret digits_;
};

/// What the technician reads off the device label.
struct Label {
    std::string device_id;
    SetupCode setup_code;

    static Result<Label> make(std::string_view device_id, std::string_view setup_code);
    /// Parse the QR / barcode string TETON:1;ID=<id>;CODE=<code>;
    static Result<Label> parse(std::string_view text);
    [[nodiscard]] std::string to_qr_string() const;
};

} // namespace keymaker
