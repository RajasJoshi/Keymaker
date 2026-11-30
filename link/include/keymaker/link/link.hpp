// The seam between the protocol core and a radio.
//
// A link moves ATT-sized chunks: the configurator (BLE central) writes to RX
// and receives TX notifications; the compute (BLE peripheral) does the
// opposite. Real BlueZ links live in the compute / configurator programs;
// sim.hpp provides a simulated link over localhost TCP so the whole flow can
// run without radios (CI, demos, tests).
#pragma once

#include "keymaker/bytes.hpp"
#include "keymaker/chunk.hpp"
#include "keymaker/error.hpp"

#include <cstddef>
#include <optional>

namespace keymaker::link {

/// Configurator side of a link (BLE central).
class CentralLink {
  public:
    CentralLink() = default;
    CentralLink(const CentralLink&) = delete;
    CentralLink& operator=(const CentralLink&) = delete;
    CentralLink(CentralLink&&) = delete;
    CentralLink& operator=(CentralLink&&) = delete;
    virtual ~CentralLink() = default;

    /// Negotiated ATT MTU.
    [[nodiscard]] virtual std::size_t mtu() const noexcept = 0;
    /// Write one chunk to the RX characteristic (with response).
    virtual keymaker::Status write(ByteView chunk) = 0;
    /// Next TX notification, or nullopt once disconnected.
    virtual Result<std::optional<Bytes>> next_notification() = 0;
};

/// Compute side of a link (BLE peripheral).
class PeripheralLink {
  public:
    PeripheralLink() = default;
    PeripheralLink(const PeripheralLink&) = delete;
    PeripheralLink& operator=(const PeripheralLink&) = delete;
    PeripheralLink(PeripheralLink&&) = delete;
    PeripheralLink& operator=(PeripheralLink&&) = delete;
    virtual ~PeripheralLink() = default;

    [[nodiscard]] virtual std::size_t mtu() const noexcept = 0;
    /// Next chunk written to RX, or nullopt once disconnected.
    virtual Result<std::optional<Bytes>> next_write() = 0;
    /// Notify one chunk on the TX characteristic.
    virtual keymaker::Status notify(ByteView chunk) = 0;
};

/// Send a whole message from the configurator.
keymaker::Status central_send(CentralLink& link, ByteView msg);
/// Receive a whole message on the configurator; nullopt once disconnected.
Result<std::optional<Bytes>> central_recv(CentralLink& link, chunk::Reassembler& r);
/// Send a whole message from the compute.
keymaker::Status peripheral_send(PeripheralLink& link, ByteView msg);
/// Receive a whole message on the compute; nullopt once disconnected.
Result<std::optional<Bytes>> peripheral_recv(PeripheralLink& link, chunk::Reassembler& r);

} // namespace keymaker::link
