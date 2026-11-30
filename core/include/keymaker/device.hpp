// Compute side of one BLE session (PROTOCOL §4-§8).
//
// Feed each reassembled message to DeviceSession::handle(); it returns
// DeviceEvents: messages to send, requests for the compute to act on
// (scan, join Wi-Fi, get the last result, finish), or an instruction to close
// the connection.
#pragma once

#include "keymaker/bytes.hpp"
#include "keymaker/crypto.hpp"
#include "keymaker/error.hpp"
#include "keymaker/label.hpp"
#include "keymaker/spake2plus.hpp"
#include "keymaker/wifi.hpp"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <variant>
#include <vector>

namespace keymaker::device {

/// The compute's factory identity. It holds the SPAKE2+ registration record
/// (w0, L), never the setup code itself.
struct DeviceIdentity {
    std::string device_id;
    Bytes cert_der;
    crypto::EcKey signing_key;
    spake2plus::VerifierRecord verifier;

    /// Load from the files written by keymaker-factory.
    static Result<std::shared_ptr<const DeviceIdentity>> from_pem(std::string_view device_id, std::string_view cert_pem,
                                                                  std::string_view key_pem,
                                                                  spake2plus::VerifierRecord verifier);
    /// The same with a key already loaded (a TPM or token key, R5). Refuses a
    /// key that does not belong to the certificate.
    static Result<std::shared_ptr<const DeviceIdentity>> from_key(std::string_view device_id, std::string_view cert_pem,
                                                                  crypto::EcKey key,
                                                                  spake2plus::VerifierRecord verifier);
};

/// Persisted setup-code attempt state (PROTOCOL §6). Every SPAKE2+ run counts
/// as an attempt from the moment the compute answers it until the configurator
/// proves the right code. Stored on disk by the
/// compute so a reboot cannot reset the lockout.
struct AttemptState {
    std::uint32_t failures = 0;
    std::uint64_t locked_until = 0; // unix seconds
    std::uint64_t last_seen = 0;    // never let the clock appear to go backwards
    bool operator==(const AttemptState&) const = default;
};

/// Where the compute persists AttemptState. save() must be atomic and durable
/// before returning. load() reports a damaged or unreadable store as an error
/// (a missing store is a fresh AttemptState, not an error). On either error
/// the session fails closed: nothing derived from the SPAKE2+ record is sent.
class AttemptStore {
  public:
    AttemptStore() = default;
    AttemptStore(const AttemptStore&) = delete;
    AttemptStore& operator=(const AttemptStore&) = delete;
    AttemptStore(AttemptStore&&) = delete;
    AttemptStore& operator=(AttemptStore&&) = delete;
    virtual ~AttemptStore() = default;
    virtual Result<AttemptState> load() = 0;
    virtual keymaker::Status save(const AttemptState& state) = 0;
};

/// In-memory store, for tests and the simulator.
class MemoryAttemptStore final : public AttemptStore {
  public:
    AttemptState state;
    Result<AttemptState> load() override { return state; }
    keymaker::Status save(const AttemptState& s) override {
        state = s;
        return {};
    }
};

struct ScanRequest {};
struct SetWifiRequest {
    WifiCredentials creds;
};
/// PROTOCOL §7.6: answer with reply_result() for the last result, or
/// reply_error("no_result", ...) when there is none.
struct GetResultRequest {};
struct FinishRequest {};
using Request = std::variant<ScanRequest, SetWifiRequest, GetResultRequest, FinishRequest>;

/// A complete message: chunk it and notify it on TX.
struct SendEvent {
    Bytes bytes;
};
/// Act on this, then answer with one of the reply_* methods.
struct RequestEvent {
    Request request;
};
/// Close the connection after sending any messages before it.
struct CloseEvent {
    std::string reason;
};
using DeviceEvent = std::variant<SendEvent, RequestEvent, CloseEvent>;

/// One BLE session on the compute. Holds a shared reference to the identity,
/// so the identity can never be destroyed while a session uses it.
class DeviceSession {
  public:
    explicit DeviceSession(std::shared_ptr<const DeviceIdentity> id);
    /// Fixed SPAKE2+ scalar y: test vectors and fuzz harnesses only.
    DeviceSession(std::shared_ptr<const DeviceIdentity> id, spake2plus::Scalar fixed_y);

    /// Handle one reassembled message. `now_unix` drives the lockout clock.
    std::vector<DeviceEvent> handle(ByteView raw, AttemptStore& store, std::uint64_t now_unix);

    [[nodiscard]] bool is_authenticated() const noexcept;
    [[nodiscard]] bool is_closed() const noexcept;

    Result<Bytes> reply_networks(const std::vector<Network>& networks);
    Result<Bytes> reply_status(std::string_view state);
    /// Final, signed answer to SetWifiRequest (PROTOCOL §7.3), and to
    /// GetResultRequest (§7.6): signed under this session's transcript hash.
    Result<Bytes> reply_result(const ResultBody& body);
    /// Answer FinishRequest; the session is over afterwards.
    Result<Bytes> reply_bye();
    Result<Bytes> reply_error(std::string_view code, std::string_view message);

  private:
    struct AwaitHello {};
    struct AwaitConfirm {
        spake2plus::Keys keys;
        Bytes m1;
        Bytes m2;
        Bytes m3;
    };
    struct Ready {
        crypto::SecureChannel chan;
    };
    struct Closed {};
    using Phase = std::variant<AwaitHello, AwaitConfirm, Ready, Closed>;

    Result<std::vector<DeviceEvent>> handle_inner(ByteView raw, AttemptStore& store, std::uint64_t now);
    Result<std::vector<DeviceEvent>> on_hello(ByteView m1, std::uint64_t v, ByteView share_p, AttemptStore& store,
                                              std::uint64_t now);
    Result<std::vector<DeviceEvent>> on_confirm(ByteView m4, ByteView confirm_p, AttemptStore& store,
                                                std::uint64_t now);
    std::vector<DeviceEvent> fail_session(const Error& e);
    Result<crypto::SecureChannel*> ready_channel();

    std::shared_ptr<const DeviceIdentity> id_;
    std::optional<spake2plus::Scalar> fixed_y_;
    Phase phase_{AwaitHello{}};
};

} // namespace keymaker::device
