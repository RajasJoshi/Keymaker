// Wi-Fi request / result types and validation (PROTOCOL §7).
#pragma once

#include "keymaker/bytes.hpp"
#include "keymaker/error.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace keymaker {

enum class Security : std::uint8_t { Wpa2, Wpa3, Wpa2Wpa3, Open, Enterprise, Wep };

std::string_view to_string(Security s) noexcept;
std::optional<Security> security_from_string(std::string_view s) noexcept;
/// v1 joins Personal networks only (802.1X EAP-TLS is designed, PROTOCOL §17).
bool is_supported(Security s) noexcept;

/// One network in a scan result.
struct Network {
    std::string ssid;
    std::uint8_t signal = 0; // 0..100
    Security security = Security::Wpa2;
    bool operator==(const Network&) const = default;
};

/// Credentials for `set_wifi`. The password is a Secret (wiped on release).
struct WifiCredentials {
    std::string ssid;
    Secret psk;
    Security security = Security::Wpa2;
    bool hidden = false;
    std::optional<std::string> country;

    /// Field rules of PROTOCOL §7.2. enterprise / wep are well-formed here;
    /// the compute answers them with `unsupported_security`.
    [[nodiscard]] Status validate() const;
};

enum class FailureReason : std::uint8_t {
    WrongPassword,
    NetworkNotFound,
    NoIp,
    Timeout,
    UnsupportedSecurity,
    DeviceError
};

std::string_view to_string(FailureReason r) noexcept;
std::optional<FailureReason> failure_reason_from_string(std::string_view s) noexcept;

/// The signed result body (PROTOCOL §7.3).
struct ResultBody {
    bool ok = false;
    std::string device_id;
    std::string ssid;
    std::optional<std::string> ip;
    std::optional<std::string> gateway;
    std::optional<bool> gateway_reachable;
    std::optional<FailureReason> reason;
    std::string boot_id;
    std::uint64_t uptime_s = 0;

    [[nodiscard]] Bytes to_json() const;
    static Result<ResultBody> from_json(ByteView data);
    bool operator==(const ResultBody&) const = default;
};

} // namespace keymaker
