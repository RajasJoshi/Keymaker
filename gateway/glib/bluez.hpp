// BlueZ adapter (docs/GATEWAY.md §4): GATT application, advertisement,
// pairing agent and connection tracking, over GDBus.
#pragma once

#include "glib.hpp"
#include "keymaker/bytes.hpp"
#include "keymaker/error.hpp"

#include <memory>
#include <string>

namespace keymaker::gateway::glib {

/// What the BlueZ adapter reports to the daemon. Device paths identify
/// connections (gateway::ConnId).
class BluezEvents {
  public:
    BluezEvents() = default;
    BluezEvents(const BluezEvents&) = delete;
    BluezEvents& operator=(const BluezEvents&) = delete;
    BluezEvents(BluezEvents&&) = delete;
    BluezEvents& operator=(BluezEvents&&) = delete;
    virtual ~BluezEvents() = default;

    virtual bool allow_pairing(const std::string& device) = 0;
    virtual void on_connected(const std::string& device) = 0;
    virtual void on_disconnected(const std::string& device) = 0;
    /// false: answer the write with an ATT error (PROTOCOL §2.3).
    virtual bool on_write(const std::string& device, ByteView chunk, std::size_t mtu) = 0;
    virtual Bytes on_read_info(const std::string& device) = 0;
};

class Bluez {
  public:
    /// Find the adapter (`adapter`, e.g. "hci0"; empty = the first one), export
    /// the GATT application, advertisement and agent objects, register the
    /// agent and start tracking connections.
    static Result<std::unique_ptr<Bluez>> create(GDBusConnection* bus, std::string device_id,
                                                 const std::string& adapter, BluezEvents& events);
    Bluez(const Bluez&) = delete;
    Bluez& operator=(const Bluez&) = delete;
    Bluez(Bluez&&) = delete;
    Bluez& operator=(Bluez&&) = delete;
    ~Bluez();

    /// Power the adapter and register the GATT application (or the reverse).
    void set_powered(bool on);
    void set_advertising(bool on);
    /// One chunk as a TX notification.
    void notify(ByteView chunk);
    void disconnect(const std::string& device);

    struct Impl;

  private:
    explicit Bluez(std::unique_ptr<Impl> impl);
    std::unique_ptr<Impl> impl_;
};

} // namespace keymaker::gateway::glib
