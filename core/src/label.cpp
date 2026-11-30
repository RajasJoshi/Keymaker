#include "keymaker/label.hpp"

#include "keymaker/constants.hpp"
#include "keymaker/crypto.hpp"

#include <algorithm>
#include <cctype>

namespace keymaker {

namespace {
std::string_view trim(std::string_view s) noexcept {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n')) {
        s.remove_prefix(1);
    }
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) {
        s.remove_suffix(1);
    }
    return s;
}
} // namespace

Result<SetupCode> SetupCode::parse(std::string_view text) {
    SecureBytes digits;
    for (const char c : text) {
        if (c == '-' || c == ' ') {
            continue;
        }
        if (c < '0' || c > '9' || digits.size() == kSetupCodeDigits) {
            return fail(ErrorKind::Invalid, "setup code must be 10 digits, like 12345-67890");
        }
        digits.push_back(static_cast<std::uint8_t>(c));
    }
    if (digits.size() != kSetupCodeDigits) {
        return fail(ErrorKind::Invalid, "setup code must be 10 digits, like 12345-67890");
    }
    return SetupCode(Secret(as_chars(digits)));
}

SetupCode SetupCode::random() {
    SecureBytes digits;
    digits.reserve(kSetupCodeDigits);
    while (digits.size() < kSetupCodeDigits) {
        SecretArray<16> pool;
        crypto::os_random(pool.bytes);
        for (const std::uint8_t b : pool.bytes) {
            // Rejection sampling: 250 = 25 * 10, so b % 10 is uniform for b < 250.
            if (b < 250 && digits.size() < kSetupCodeDigits) {
                digits.push_back(static_cast<std::uint8_t>('0' + (b % 10)));
            }
        }
    }
    return SetupCode(Secret(as_chars(digits)));
}

std::string SetupCode::formatted() const {
    const std::string_view d = digits();
    constexpr std::size_t kHalf = kSetupCodeDigits / 2;
    std::string out(d.substr(0, kHalf));
    out.push_back('-');
    out.append(d.substr(kHalf));
    return out;
}

Result<Label> Label::make(std::string_view device_id, std::string_view setup_code) {
    std::string id(trim(device_id));
    std::ranges::transform(id, id.begin(),
                           [](char c) { return static_cast<char>(std::toupper(static_cast<unsigned char>(c))); });
    if (!is_valid_device_id(id)) {
        return fail(ErrorKind::Invalid, "device id must be 6 hex characters, like 3F9A2C");
    }
    auto code = SetupCode::parse(setup_code);
    if (!code) {
        return fail(code.error());
    }
    return Label{.device_id = std::move(id), .setup_code = std::move(*code)};
}

Result<Label> Label::parse(std::string_view text) {
    std::string_view rest = trim(text);
    constexpr std::string_view kPrefix = "TETON:1;";
    if (!rest.starts_with(kPrefix)) {
        return fail(ErrorKind::Invalid, "not a Teton setup card (expected TETON:1;ID=...;CODE=...;)");
    }
    rest.remove_prefix(kPrefix.size());
    std::string_view id;
    std::string_view code;
    while (!rest.empty()) {
        const std::size_t semi = rest.find(';');
        const std::string_view field = rest.substr(0, semi);
        rest = (semi == std::string_view::npos) ? std::string_view{} : rest.substr(semi + 1);
        const std::size_t eq = field.find('=');
        if (eq == std::string_view::npos) {
            continue;
        }
        const std::string_view key = field.substr(0, eq);
        const std::string_view value = field.substr(eq + 1);
        if (key == "ID") {
            id = value;
        } else if (key == "CODE") {
            code = value;
        } // unknown fields ignored (forward compatible)
    }
    if (!id.empty() && code.empty()) {
        // PROTOCOL §10, R16: the label on the compute carries only the ID.
        return fail(ErrorKind::Invalid,
                    "this is the device label (ID only): scan the setup card that came with Teton-" + std::string(id));
    }
    if (id.empty() || code.empty()) {
        return fail(ErrorKind::Invalid, "setup card is missing ID or CODE");
    }
    return make(id, code);
}

std::string Label::to_qr_string() const {
    return "TETON:1;ID=" + device_id + ";CODE=" + std::string(setup_code.digits()) + ";";
}

} // namespace keymaker
