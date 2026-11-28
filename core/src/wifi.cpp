#include "keymaker/wifi.hpp"

#include "json.hpp"

#include <array>
#include <cctype>
#include <utility>

namespace keymaker {

namespace {
constexpr std::array<std::pair<Security, std::string_view>, 6> kSecurity{{
    {Security::Wpa2, "wpa2"},
    {Security::Wpa3, "wpa3"},
    {Security::Wpa2Wpa3, "wpa2/wpa3"},
    {Security::Open, "open"},
    {Security::Enterprise, "enterprise"},
    {Security::Wep, "wep"},
}};
constexpr std::array<std::pair<FailureReason, std::string_view>, 6> kReasons{{
    {FailureReason::WrongPassword, "wrong_password"},
    {FailureReason::NetworkNotFound, "network_not_found"},
    {FailureReason::NoIp, "no_ip"},
    {FailureReason::Timeout, "timeout"},
    {FailureReason::UnsupportedSecurity, "unsupported_security"},
    {FailureReason::DeviceError, "device_error"},
}};

/// Number of UTF-8 code points (continuation bytes are not counted).
std::size_t utf8_length(std::string_view s) noexcept {
    std::size_t n = 0;
    for (const char c : s) {
        if ((static_cast<unsigned char>(c) & 0xC0U) != 0x80U) {
            ++n;
        }
    }
    return n;
}
} // namespace

std::string_view to_string(Security s) noexcept {
    for (const auto& [k, v] : kSecurity) {
        if (k == s) {
            return v;
        }
    }
    return "wpa2";
}

std::optional<Security> security_from_string(std::string_view s) noexcept {
    for (const auto& [k, v] : kSecurity) {
        if (v == s) {
            return k;
        }
    }
    return std::nullopt;
}

bool is_supported(Security s) noexcept {
    return s == Security::Wpa2 || s == Security::Wpa3 || s == Security::Wpa2Wpa3 || s == Security::Open;
}

std::string_view to_string(FailureReason r) noexcept {
    for (const auto& [k, v] : kReasons) {
        if (k == r) {
            return v;
        }
    }
    return "device_error";
}

std::optional<FailureReason> failure_reason_from_string(std::string_view s) noexcept {
    for (const auto& [k, v] : kReasons) {
        if (v == s) {
            return k;
        }
    }
    return std::nullopt;
}

Status WifiCredentials::validate() const {
    if (ssid.empty() || ssid.size() > 32) {
        return fail(ErrorKind::Invalid, "network name must be 1 to 32 bytes");
    }
    const std::string_view p = psk.view();
    switch (security) {
    case Security::Wpa2:
    case Security::Wpa2Wpa3: {
        bool hex64 = p.size() == 64;
        bool printable = true;
        for (const char c : p) {
            const auto u = static_cast<unsigned char>(c);
            hex64 = hex64 && std::isxdigit(u) != 0;
            printable = printable && u >= 0x20 && u <= 0x7E;
        }
        const bool len_ok = p.size() >= 8 && p.size() <= 63;
        if (!(hex64 || (len_ok && printable))) {
            return fail(ErrorKind::Invalid, "WPA2 password must be 8 to 63 printable characters (or 64 hex digits)");
        }
        break;
    }
    case Security::Wpa3: {
        const std::size_t n = utf8_length(p);
        if (n < 1 || n > 128) {
            return fail(ErrorKind::Invalid, "WPA3 password must be 1 to 128 characters");
        }
        break;
    }
    case Security::Open:
        if (!p.empty()) {
            return fail(ErrorKind::Invalid, "an open network takes no password");
        }
        break;
    case Security::Enterprise:
    case Security::Wep:
        break;
    }
    if (country) {
        const std::string& c = *country;
        if (c.size() != 2 || c.at(0) < 'A' || c.at(0) > 'Z' || c.at(1) < 'A' || c.at(1) > 'Z') {
            return fail(ErrorKind::Invalid, "country must be a 2-letter code like GB or US");
        }
    }
    return {};
}

Bytes ResultBody::to_json() const {
    json::Ordered j;
    j["ok"] = ok;
    j["device_id"] = device_id;
    j["ssid"] = ssid;
    if (ip) {
        j["ip"] = *ip;
    }
    if (gateway) {
        j["gateway"] = *gateway;
    }
    if (gateway_reachable) {
        j["gateway_reachable"] = *gateway_reachable;
    }
    if (reason) {
        j["reason"] = std::string(to_string(*reason));
    }
    j["boot_id"] = boot_id;
    j["uptime_s"] = uptime_s;
    return json::dump(j);
}

Result<ResultBody> ResultBody::from_json(ByteView data) {
    auto parsed = json::parse(data, "result body");
    if (!parsed) {
        return fail(parsed.error());
    }
    const json::Object o(*parsed, "result body");
    ResultBody b;
    auto ok = o.boolean("ok");
    auto dev = o.string("device_id");
    auto ssid = o.string("ssid");
    auto boot = o.string("boot_id");
    auto up = o.uint("uptime_s");
    if (!ok || !dev || !ssid || !boot || !up) {
        return fail(ErrorKind::Protocol, "malformed result body");
    }
    b.ok = *ok;
    b.device_id = std::move(*dev);
    b.ssid = std::move(*ssid);
    b.boot_id = std::move(*boot);
    b.uptime_s = *up;
    auto ip = o.opt_string("ip");
    auto gw = o.opt_string("gateway");
    auto reach = o.opt_boolean("gateway_reachable");
    auto reason = o.opt_string("reason");
    if (!ip || !gw || !reach || !reason) {
        return fail(ErrorKind::Protocol, "malformed result body");
    }
    b.ip = std::move(*ip);
    b.gateway = std::move(*gw);
    b.gateway_reachable = *reach;
    if (const std::optional<std::string>& r = *reason; r.has_value()) {
        b.reason = failure_reason_from_string(*r);
        if (!b.reason) {
            return fail(ErrorKind::Protocol, "malformed result body");
        }
    }
    return b;
}

} // namespace keymaker
