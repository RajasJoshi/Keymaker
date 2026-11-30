#include "keymaker/msg.hpp"

#include "json.hpp"
#include "keymaker/base64.hpp"
#include "keymaker/constants.hpp"

#include <limits>

namespace keymaker::msg {

namespace {

Result<Bytes> b64_field(const json::Object& o, std::string_view key) {
    auto s = o.string(key);
    if (!s) {
        return fail(s.error());
    }
    auto b = base64::decode(*s);
    if (!b) {
        return fail(ErrorKind::Protocol, std::string(key) + ": invalid base64");
    }
    return b;
}

Result<std::string> type_of(const json::Value& j, std::string_view what) {
    return json::Object(j, what).string("t");
}

Error unknown_type() {
    return Error::protocol("unknown message type");
}

} // namespace

// ----------------------------------------------------------------- builders

Bytes client_hello(ByteView share) {
    json::Ordered j;
    j["t"] = "hello";
    j["v"] = kProtocolVersion;
    j["share"] = base64::encode(share);
    return json::dump(j);
}

Bytes server_hello(std::string_view device_id, ByteView share, ByteView cert) {
    json::Ordered j;
    j["t"] = "hello";
    j["v"] = kProtocolVersion;
    j["device_id"] = std::string(device_id);
    j["share"] = base64::encode(share);
    j["cert"] = base64::encode(cert);
    return json::dump(j);
}

Bytes device_auth(ByteView sig, ByteView confirm_v) {
    json::Ordered j;
    j["t"] = "device_auth";
    j["sig"] = base64::encode(sig);
    j["confirm"] = base64::encode(confirm_v);
    return json::dump(j);
}

Bytes confirm(ByteView confirm_p) {
    json::Ordered j;
    j["t"] = "confirm";
    j["confirm"] = base64::encode(confirm_p);
    return json::dump(j);
}

Bytes plain_error(std::string_view code, std::optional<std::uint64_t> retry_after,
                  std::optional<std::uint32_t> attempts_left) {
    json::Ordered j;
    j["t"] = "error";
    j["code"] = std::string(code);
    if (retry_after) {
        j["retry_after"] = *retry_after;
    }
    if (attempts_left) {
        j["attempts_left"] = *attempts_left;
    }
    return json::dump(j);
}

Bytes record(std::uint64_t n, std::string_view iv_b64, std::string_view ct_b64) {
    json::Ordered j;
    j["t"] = "enc";
    j["n"] = n;
    j["iv"] = std::string(iv_b64);
    j["ct"] = std::string(ct_b64);
    return json::dump(j);
}

Bytes inner_simple(std::string_view type) {
    json::Ordered j;
    j["t"] = std::string(type);
    return json::dump(j);
}

Bytes inner_networks(const std::vector<Network>& networks) {
    json::Ordered list = json::Ordered::array();
    for (const Network& n : networks) {
        json::Ordered e;
        e["ssid"] = n.ssid;
        e["signal"] = n.signal;
        e["security"] = std::string(to_string(n.security));
        list.push_back(std::move(e));
    }
    json::Ordered j;
    j["t"] = "networks";
    j["networks"] = std::move(list);
    return json::dump(j);
}

SecureBytes inner_set_wifi(const WifiCredentials& c) {
    json::Ordered j;
    j["t"] = "set_wifi";
    j["ssid"] = c.ssid;
    j["psk"] = c.psk.view(); // built straight into the JSON value: no std::string temporary left on the stack
    j["security"] = std::string(to_string(c.security));
    j["hidden"] = c.hidden;
    if (c.country) {
        j["country"] = *c.country;
    }
    return json::dump_secure(j, {"psk"});
}

Bytes inner_status(std::string_view state) {
    json::Ordered j;
    j["t"] = "status";
    j["state"] = std::string(state);
    return json::dump(j);
}

Bytes inner_result(ByteView body, ByteView sig) {
    json::Ordered j;
    j["t"] = "result";
    j["body"] = base64::encode(body);
    j["sig"] = base64::encode(sig);
    return json::dump(j);
}

Bytes inner_error(std::string_view code, std::optional<std::uint32_t> attempts_left,
                  std::optional<std::string_view> message) {
    json::Ordered j;
    j["t"] = "error";
    j["code"] = std::string(code);
    if (attempts_left) {
        j["attempts_left"] = *attempts_left;
    }
    if (message) {
        j["msg"] = std::string(*message);
    }
    return json::dump(j);
}

// ----------------------------------------------------------------- parsers

Result<ToDevice> parse_to_device(ByteView data) {
    auto j = json::parse(data, "message");
    if (!j) {
        return fail(j.error());
    }
    const json::Object o(*j, "message");
    auto t = type_of(*j, "message");
    if (!t) {
        return fail(t.error());
    }
    if (*t == "hello") {
        auto v = o.uint("v");
        auto share = b64_field(o, "share");
        if (!v) {
            return fail(v.error());
        }
        if (!share) {
            return fail(share.error());
        }
        return ClientHello{.v = *v, .share = std::move(*share)};
    }
    if (*t == "confirm") {
        auto c = b64_field(o, "confirm");
        if (!c) {
            return fail(c.error());
        }
        return Confirm{std::move(*c)};
    }
    if (*t == "enc") {
        auto n = o.uint("n");
        auto iv = o.string("iv");
        auto ct = o.string("ct");
        if (!n || !iv || !ct) {
            return fail(ErrorKind::Protocol, "malformed record");
        }
        return Record{.n = *n, .iv = std::move(*iv), .ct = std::move(*ct)};
    }
    return fail(unknown_type());
}

Result<ToConfigurator> parse_to_configurator(ByteView data) {
    auto j = json::parse(data, "message");
    if (!j) {
        return fail(j.error());
    }
    const json::Object o(*j, "message");
    auto t = type_of(*j, "message");
    if (!t) {
        return fail(t.error());
    }
    if (*t == "hello") {
        auto v = o.uint("v");
        auto id = o.string("device_id");
        auto share = b64_field(o, "share");
        auto cert = b64_field(o, "cert");
        if (!v || !id || !share || !cert) {
            return fail(ErrorKind::Protocol, "malformed hello");
        }
        return ServerHello{.v = *v, .device_id = std::move(*id), .share = std::move(*share), .cert = std::move(*cert)};
    }
    if (*t == "device_auth") {
        auto sig = b64_field(o, "sig");
        auto c = b64_field(o, "confirm");
        if (!sig || !c) {
            return fail(ErrorKind::Protocol, "malformed device_auth");
        }
        return DeviceAuth{.sig = std::move(*sig), .confirm = std::move(*c)};
    }
    if (*t == "enc") {
        auto n = o.uint("n");
        auto iv = o.string("iv");
        auto ct = o.string("ct");
        if (!n || !iv || !ct) {
            return fail(ErrorKind::Protocol, "malformed record");
        }
        return Record{.n = *n, .iv = std::move(*iv), .ct = std::move(*ct)};
    }
    if (*t == "error") {
        auto code = o.string("code");
        auto retry = o.opt_uint("retry_after");
        auto left = o.opt_uint("attempts_left");
        if (!code || !retry || !left) {
            return fail(ErrorKind::Protocol, "malformed error");
        }
        std::optional<std::uint32_t> attempts;
        if (const std::optional<std::uint64_t>& raw = *left; raw.has_value()) {
            if (*raw > std::numeric_limits<std::uint32_t>::max()) {
                return fail(ErrorKind::Protocol, "malformed error");
            }
            attempts = static_cast<std::uint32_t>(*raw);
        }
        return PlainError{.code = std::move(*code), .retry_after = *retry, .attempts_left = attempts};
    }
    return fail(unknown_type());
}

namespace {
Result<Inner> parse_set_wifi(json::Value& j) {
    const json::Object o(j, "set_wifi");
    auto ssid = o.string("ssid");
    auto security = o.string("security");
    auto hidden = o.opt_boolean("hidden");
    auto country = o.opt_string("country");
    const auto* psk = j.contains("psk") ? &j.at("psk") : nullptr;
    if (!ssid || !security || !hidden || !country || psk == nullptr || !psk->is_string()) {
        json::wipe_string(j, "psk");
        return fail(ErrorKind::Protocol, "malformed set_wifi");
    }
    const auto sec = security_from_string(*security);
    if (!sec) {
        json::wipe_string(j, "psk");
        return fail(ErrorKind::Protocol, "malformed set_wifi (field 'security')");
    }
    WifiCredentials c;
    c.ssid = std::move(*ssid);
    c.psk = Secret(psk->get_ref<const std::string&>());
    c.security = *sec;
    c.hidden = hidden->value_or(false);
    c.country = std::move(*country);
    json::wipe_string(j, "psk");
    return SetWifi{std::move(c)};
}

Result<Inner> parse_networks(const json::Object& o) {
    auto arr = o.array("networks");
    if (!arr) {
        return fail(arr.error());
    }
    Networks out;
    for (const auto& e : **arr) {
        if (!e.is_object()) {
            return fail(ErrorKind::Protocol, "malformed networks");
        }
        const json::Object n(e, "network");
        auto ssid = n.string("ssid");
        auto signal = n.uint("signal");
        auto security = n.string("security");
        if (!ssid || !signal || !security || *signal > 100) {
            return fail(ErrorKind::Protocol, "malformed networks");
        }
        const auto sec = security_from_string(*security);
        if (!sec) {
            return fail(ErrorKind::Protocol, "malformed networks");
        }
        out.networks.push_back(
            Network{.ssid = std::move(*ssid), .signal = static_cast<std::uint8_t>(*signal), .security = *sec});
    }
    return out;
}
} // namespace

Result<Inner> parse_inner(ByteView data) {
    auto j = json::parse(data, "record");
    if (!j) {
        return fail(j.error());
    }
    const json::Object o(*j, "record");
    auto t = type_of(*j, "record");
    if (!t) {
        json::wipe_string(*j, "psk");
        return fail(t.error());
    }
    if (*t == "set_wifi") {
        return parse_set_wifi(*j);
    }
    json::wipe_string(*j, "psk"); // never keep a stray password field around
    if (*t == "auth_ok") {
        return AuthOk{};
    }
    if (*t == "scan") {
        return Scan{};
    }
    if (*t == "networks") {
        return parse_networks(o);
    }
    if (*t == "status") {
        auto state = o.string("state");
        if (!state) {
            return fail(state.error());
        }
        return StatusUpdate{std::move(*state)};
    }
    if (*t == "result") {
        auto body = b64_field(o, "body");
        auto sig = b64_field(o, "sig");
        if (!body || !sig) {
            return fail(ErrorKind::Protocol, "malformed result");
        }
        return ResultMsg{.body = std::move(*body), .sig = std::move(*sig)};
    }
    if (*t == "get_result") {
        return GetResult{};
    }
    if (*t == "finish") {
        return Finish{};
    }
    if (*t == "bye") {
        return Bye{};
    }
    if (*t == "error") {
        auto code = o.string("code");
        auto left = o.opt_uint("attempts_left");
        auto message = o.opt_string("msg");
        if (!code || !left || !message) {
            return fail(ErrorKind::Protocol, "malformed error");
        }
        std::optional<std::uint32_t> attempts;
        if (const std::optional<std::uint64_t>& raw = *left; raw.has_value()) {
            if (*raw > std::numeric_limits<std::uint32_t>::max()) {
                return fail(ErrorKind::Protocol, "malformed error");
            }
            attempts = static_cast<std::uint32_t>(*raw);
        }
        return InnerError{.code = std::move(*code), .attempts_left = attempts, .message = std::move(*message)};
    }
    return fail(unknown_type());
}

} // namespace keymaker::msg
