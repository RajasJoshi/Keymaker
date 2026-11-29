// Configurator side of one BLE session (PROTOCOL §4-§8).
//
// ConfiguratorSession::start() returns M1 (the SPAKE2+ share). Feed every
// reassembled message from the device to handle(). The configurator answers
// with its SPAKE2+ confirmation (M4) only after the device certificate, the
// handshake signature AND the device's own confirmation all check out, so a
// device that does not know the setup code never gets Wi-Fi credentials.
#pragma once

#include "keymaker/bytes.hpp"
#include "keymaker/cert.hpp"
#include "keymaker/crypto.hpp"
#include "keymaker/error.hpp"
#include "keymaker/label.hpp"
#include "keymaker/spake2plus.hpp"
#include "keymaker/wifi.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace keymaker::configurator {

/// A verified result plus everything needed to re-verify it later (a receipt).
struct SignedResult {
    ResultBody body;
    Bytes body_bytes;
    Bytes sig_der;
    crypto::Hash transcript_hash{};
    Bytes cert_der;
};

/// Handshake in progress; nothing to do.
struct Pending {};
/// The device proved its identity and its knowledge of the setup code.
/// Send these bytes (M4, our SPAKE2+ confirmation).
struct SendBytes {
    Bytes bytes;
};
/// Setup code accepted; requests may now be sent.
struct Authenticated {};
struct NetworksEvent {
    std::vector<Network> networks;
};
struct StatusEvent {
    std::string state;
};
/// A result whose signature verified against the device certificate.
struct ResultEvent {
    SignedResult result;
};
struct ByeEvent {};
/// The device reported an error (wrong code, locked out, busy, bad request...).
struct DeviceErrorEvent {
    std::string code;
    std::optional<std::string> message;
    std::optional<std::uint32_t> attempts_left;
    std::optional<std::uint64_t> retry_after;
};

using ConfigEvent = std::variant<Pending, SendBytes, Authenticated, NetworksEvent, StatusEvent, ResultEvent, ByeEvent,
                                 DeviceErrorEvent>;

/// Re-verify a stored receipt offline (used by `keymaker verify-receipts`).
Result<ResultBody> verify_receipt(const cert::TrustAnchor& anchor, ByteView cert_der, const crypto::Hash& th,
                                  ByteView body_bytes, ByteView sig_der, std::string_view device_id,
                                  std::uint64_t now_unix);

/// One BLE session on the configurator.
class ConfiguratorSession {
  public:
    /// Begin a session with the device on `label`. Returns the session and M1.
    /// Derives the SPAKE2+ secrets from the code (scrypt, 128 MiB: about
    /// 0.3 s measured on a laptop, PROTOCOL §4.1).
    static std::pair<ConfiguratorSession, Bytes> start(cert::TrustAnchor anchor, const Label& label,
                                                       std::uint64_t now_unix);
    /// With secrets already derived (batch mode, tests). A non-empty `fixed_x`
    /// fixes the SPAKE2+ scalar: test vectors and fuzz harnesses only.
    static Result<std::pair<ConfiguratorSession, Bytes>> start(cert::TrustAnchor anchor, std::string device_id,
                                                               const spake2plus::ProverSecrets& secrets,
                                                               std::uint64_t now_unix, ByteView fixed_x = {});

    /// Handle one reassembled message from the device. Any error means the
    /// session must be aborted (disconnect); nothing more may be sent.
    Result<ConfigEvent> handle(ByteView raw);

    /// The verified device, once its certificate has been checked.
    [[nodiscard]] const cert::VerifiedDevice* device() const noexcept;
    [[nodiscard]] bool is_authenticated() const noexcept;

    Result<Bytes> request_scan();
    /// Rejects malformed or unsupported credentials locally, so they are never sent.
    Result<Bytes> request_set_wifi(const WifiCredentials& creds);
    /// PROTOCOL §7.6: the device's last result, signed for this session
    /// (after a lost link, before acknowledging it with finish).
    Result<Bytes> request_get_result();
    Result<Bytes> request_finish();

  private:
    struct AwaitHello {};
    struct AwaitDeviceAuth {
        Bytes m2;
        cert::VerifiedDevice device;
        spake2plus::Keys keys;
    };
    struct AwaitAuthOk {
        crypto::SecureChannel chan;
        cert::VerifiedDevice device;
    };
    struct Ready {
        crypto::SecureChannel chan;
        cert::VerifiedDevice device;
    };
    struct Closed {};
    using Phase = std::variant<AwaitHello, AwaitDeviceAuth, AwaitAuthOk, Ready, Closed>;

    ConfiguratorSession(cert::TrustAnchor anchor, std::string device_id, std::uint64_t now, spake2plus::Prover prover,
                        Bytes m1);
    Result<ConfigEvent> handle_inner(ByteView raw);
    Result<ConfigEvent> on_record(std::uint64_t n, std::string_view iv, std::string_view ct);
    Result<crypto::SecureChannel*> ready_channel();

    cert::TrustAnchor anchor_;
    std::string device_id_; // from the label
    std::uint64_t now_;
    spake2plus::Prover prover_;
    Bytes m1_;
    Phase phase_{AwaitHello{}};
};

} // namespace keymaker::configurator
