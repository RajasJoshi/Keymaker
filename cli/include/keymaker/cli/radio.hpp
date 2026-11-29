// The configurator's view of the radio (ARCHITECTURE §2.1): find a gateway by
// its device ID, connect, pair, and move ATT chunks. BlueZ implements it on a
// real adapter (cli/bluez/), SimRadio on the simulated link (tests, demos).
#pragma once

#include "keymaker/bytes.hpp"
#include "keymaker/error.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string_view>
#include <vector>

namespace keymaker::cli {

/// One connected, paired gateway.
class Connection {
  public:
    Connection() = default;
    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;
    Connection(Connection&&) = delete;
    Connection& operator=(Connection&&) = delete;
    /// Disconnects and forgets the gateway: no bond is kept (PROTOCOL §2.5).
    virtual ~Connection() = default;

    /// Negotiated ATT MTU.
    [[nodiscard]] virtual std::size_t mtu() const noexcept = 0;
    /// Write one chunk to RX (with response).
    virtual keymaker::Status write(ByteView chunk) = 0;
    /// The next TX notification; nullopt when the link dropped or nothing came within `timeout`.
    virtual Result<std::optional<Bytes>> next_notification(std::chrono::milliseconds timeout) = 0;
    /// The INFO characteristic (PROTOCOL §2.2); nullopt if this link has none (simulated link).
    virtual Result<std::optional<Bytes>> read_info() = 0;
};

class Radio {
  public:
    Radio() = default;
    Radio(const Radio&) = delete;
    Radio& operator=(const Radio&) = delete;
    Radio(Radio&&) = delete;
    Radio& operator=(Radio&&) = delete;
    virtual ~Radio() = default;

    /// Look for Teton-<device_id> advertising the Keymaker service. Returns its
    /// signal strength in dBm when found (0 if unknown), nullopt when not.
    virtual Result<std::optional<int>> find(std::string_view device_id, std::chrono::milliseconds timeout) = 0;
    /// Connect, pair (LE Secure Connections, Just Works, no prompt) and subscribe to TX.
    virtual Result<std::unique_ptr<Connection>> connect(std::string_view device_id) = 0;
};

/// Simulated gateways on localhost ports (link/sim.hpp).
class SimRadio final : public Radio {
  public:
    explicit SimRadio(std::vector<std::uint16_t> ports) : ports_(std::move(ports)) {}
    Result<std::optional<int>> find(std::string_view device_id, std::chrono::milliseconds timeout) override;
    Result<std::unique_ptr<Connection>> connect(std::string_view device_id) override;

  private:
    std::vector<std::uint16_t> ports_;
};

} // namespace keymaker::cli
