// Wire messages (PROTOCOL §3, §4, §5, §7, §8).
//
// Builders keep "t" first and a fixed field order, so our bytes match the
// reference. Parsers return typed variants: each side can only *understand*
// the messages it is allowed to receive. Receivers never re-serialise:
// transcripts hash the exact bytes on the wire.
#pragma once

#include "keymaker/bytes.hpp"
#include "keymaker/error.hpp"
#include "keymaker/wifi.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace keymaker::msg {

// ----------------------------------------------------------------- builders (plaintext)
Bytes client_hello(ByteView share);                                            // M1: SPAKE2+ shareP
Bytes server_hello(std::string_view device_id, ByteView share, ByteView cert); // M2: shareV + certificate
Bytes device_auth(ByteView sig, ByteView confirm);                             // M3: signature + confirmV
Bytes confirm(ByteView confirm);                                               // M4: confirmP
Bytes plain_error(std::string_view code, std::optional<std::uint64_t> retry_after,
                  std::optional<std::uint32_t> attempts_left = std::nullopt);
Bytes record(std::uint64_t n, std::string_view iv_b64, std::string_view ct_b64);

// ----------------------------------------------------------------- builders (inner, encrypted)
Bytes inner_simple(std::string_view type); // auth_ok, scan, get_result, finish, bye
Bytes inner_networks(const std::vector<Network>& networks);
SecureBytes inner_set_wifi(const WifiCredentials& creds);
Bytes inner_status(std::string_view state);
Bytes inner_result(ByteView body, ByteView sig);
Bytes inner_error(std::string_view code, std::optional<std::uint32_t> attempts_left,
                  std::optional<std::string_view> message);

// ----------------------------------------------------------------- parsed messages
struct ClientHello {
    std::uint64_t v;
    Bytes share; // SPAKE2+ shareP (65-byte point)
};
struct ServerHello {
    std::uint64_t v;
    std::string device_id;
    Bytes share; // SPAKE2+ shareV (65-byte point)
    Bytes cert;
};
struct DeviceAuth {
    Bytes sig;
    Bytes confirm; // confirmV
};
struct Confirm {
    Bytes confirm; // confirmP
};
struct Record {
    std::uint64_t n;
    std::string iv; // base64 of the 12-byte GCM IV
    std::string ct;
};
struct PlainError {
    std::string code;
    std::optional<std::uint64_t> retry_after;
    std::optional<std::uint32_t> attempts_left;
};

using ToDevice = std::variant<ClientHello, Confirm, Record>;
using ToConfigurator = std::variant<ServerHello, DeviceAuth, Record, PlainError>;

struct AuthOk {};
struct Scan {};
struct Networks {
    std::vector<Network> networks;
};
struct SetWifi {
    WifiCredentials creds;
};
struct StatusUpdate {
    std::string state;
};
struct ResultMsg {
    Bytes body;
    Bytes sig;
};
struct GetResult {}; // PROTOCOL §7.6
struct Finish {};
struct Bye {};
struct InnerError {
    std::string code;
    std::optional<std::uint32_t> attempts_left;
    std::optional<std::string> message;
};

using Inner =
    std::variant<AuthOk, Scan, Networks, SetWifi, StatusUpdate, ResultMsg, GetResult, Finish, Bye, InnerError>;

Result<ToDevice> parse_to_device(ByteView data);
Result<ToConfigurator> parse_to_configurator(ByteView data);
/// Parse a decrypted inner message. For set_wifi the password is moved into a
/// Secret and the parser's copy is overwritten.
Result<Inner> parse_inner(ByteView data);

} // namespace keymaker::msg
