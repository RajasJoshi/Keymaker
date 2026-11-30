// The setup card: TETON:1;ID=3F9A2C;CODE=1234567890;  (PROTOCOL §10). The
// label on the compute itself carries only TETON:1;ID=3F9A2C; (R16).
#pragma once

#include "keymaker/bytes.hpp"
#include "keymaker/error.hpp"

#include <cstddef>
#include <string>
#include <string_view>

namespace keymaker {

/// Digits in a setup code (PROTOCOL §6): 10^10 codes, uniformly random.
inline constexpr std::size_t kSetupCodeDigits = 10;

/// The 10-digit setup code, separators removed. Stored as a Secret.
class SetupCode {
  public:
    /// Accepts 1234567890, 12345-67890, 12345 67890 (dashes and spaces anywhere).
    static Result<SetupCode> parse(std::string_view text);
    /// A fresh code, every digit uniform from the OS CSPRNG (PROTOCOL §6): the factory's.
    static SetupCode random();

    [[nodiscard]] std::string_view digits() const noexcept { return digits_.view(); }
    /// "12345-67890", for labels and screens.
    [[nodiscard]] std::string formatted() const;
    bool operator==(const SetupCode&) const = default;

  private:
    explicit SetupCode(Secret digits) : digits_(std::move(digits)) {}
    Secret digits_;
};

/// What the technician scans from the setup card.
struct Label {
    std::string device_id;
    SetupCode setup_code;

    static Result<Label> make(std::string_view device_id, std::string_view setup_code);
    /// Parse the QR / barcode string TETON:1;ID=<id>;CODE=<code>;
    static Result<Label> parse(std::string_view text);
    [[nodiscard]] std::string to_qr_string() const;
};

} // namespace keymaker
