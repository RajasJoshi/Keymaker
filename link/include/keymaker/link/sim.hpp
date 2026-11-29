// Simulated BLE link over localhost TCP.
//
// Models exactly what BLE gives the protocol: an advertisement (name + service
// UUID + ATT MTU), ordered chunk writes from the central, ordered chunk
// notifications from the peripheral. Frames on the socket:
//     kind(1) || u16be(len) || payload      kind: 'A' advert, 'W' write, 'N' notify
//
// A development and CI tool: not a radio and not a security boundary (the
// protocol itself provides the security). Binds to 127.0.0.1 only.
#pragma once

#include "keymaker/link/capture.hpp"
#include "keymaker/link/link.hpp"

#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace keymaker::link::sim {

inline constexpr std::uint16_t kDefaultPort = 47800;
inline constexpr std::size_t kDefaultMtu = 185;

/// Owns a socket file descriptor (closed exactly once).
class Fd {
  public:
    Fd() = default;
    explicit Fd(int fd) noexcept : fd_(fd) {}
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    Fd(Fd&& o) noexcept;
    Fd& operator=(Fd&& o) noexcept;
    ~Fd();
    [[nodiscard]] int get() const noexcept { return fd_; }
    [[nodiscard]] bool valid() const noexcept { return fd_ >= 0; }

  private:
    int fd_ = -1;
};

/// A gateway found by scan().
struct Discovered {
    std::string name;
    std::uint16_t port;
    bool operator==(const Discovered&) const = default;
};

class SimPeripheralConn;

/// A simulated advertising gateway (listens on 127.0.0.1).
class SimPeripheral {
  public:
    /// port 0 = pick a free port (tests).
    static Result<SimPeripheral> bind(std::uint16_t port, std::string name, std::size_t mtu,
                                      std::shared_ptr<Capture> capture);
    [[nodiscard]] std::uint16_t port() const noexcept { return port_; }
    /// Wait for the next central. Scanners also connect briefly; their
    /// connection simply ends without writes.
    Result<std::unique_ptr<SimPeripheralConn>> accept();

  private:
    SimPeripheral(Fd fd, std::uint16_t port, Bytes advert, std::size_t mtu, std::shared_ptr<Capture> capture);
    Fd listener_;
    std::uint16_t port_;
    Bytes advert_;
    std::size_t mtu_;
    std::shared_ptr<Capture> capture_;
};

class SimPeripheralConn final : public PeripheralLink {
  public:
    SimPeripheralConn(Fd fd, std::size_t mtu, std::shared_ptr<Capture> capture);
    [[nodiscard]] std::size_t mtu() const noexcept override { return mtu_; }
    Result<std::optional<Bytes>> next_write() override;
    keymaker::Status notify(ByteView chunk) override;

  private:
    Fd fd_;
    std::size_t mtu_;
    std::shared_ptr<Capture> capture_;
};

class SimCentralConn final : public CentralLink {
  public:
    SimCentralConn(Fd fd, std::size_t mtu, std::string name);
    [[nodiscard]] std::size_t mtu() const noexcept override { return mtu_; }
    keymaker::Status write(ByteView chunk) override;
    Result<std::optional<Bytes>> next_notification() override;
    /// Advertised name, e.g. "Teton-3F9A2C".
    [[nodiscard]] const std::string& name() const noexcept { return name_; }
    /// Make next_notification() fail after `timeout` without data (0 = wait forever).
    keymaker::Status set_receive_timeout(std::chrono::milliseconds timeout);

  private:
    Fd fd_;
    std::size_t mtu_;
    std::string name_;
};

/// Look for simulated gateways on these localhost ports.
std::vector<Discovered> scan(const std::vector<std::uint16_t>& ports, std::chrono::milliseconds timeout);
/// Connect to a simulated gateway on a localhost port.
Result<std::unique_ptr<SimCentralConn>> connect(std::uint16_t port);

} // namespace keymaker::link::sim
