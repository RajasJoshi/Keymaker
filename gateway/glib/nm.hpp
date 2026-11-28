// NetworkManager adapter (docs/GATEWAY.md §5), through libnm.
#pragma once

#include "keymaker/error.hpp"
#include "keymaker/gateway/agent.hpp"
#include "keymaker/wifi.hpp"

#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace keymaker::gateway::glib {

class NmEvents {
  public:
    NmEvents() = default;
    NmEvents(const NmEvents&) = delete;
    NmEvents& operator=(const NmEvents&) = delete;
    NmEvents(NmEvents&&) = delete;
    NmEvents& operator=(NmEvents&&) = delete;
    virtual ~NmEvents() = default;

    virtual void on_scan_result(const Result<std::vector<Network>>& networks) = 0;
    virtual void on_wifi_result(const WifiOutcome& outcome) = 0;
    /// Keymaker's connection (by UUID) is up or down.
    virtual void on_connectivity(bool up) = 0;
};

class Nm {
  public:
    /// Connect to NetworkManager and pick the Wi-Fi device (`interface`, or
    /// the first Wi-Fi device when empty).
    static Result<std::unique_ptr<Nm>> create(const std::string& interface, NmEvents& events);
    Nm(const Nm&) = delete;
    Nm& operator=(const Nm&) = delete;
    Nm(Nm&&) = delete;
    Nm& operator=(Nm&&) = delete;
    ~Nm();

    void scan();
    /// Join the network; replaces the connection Keymaker made in this session.
    void apply(const WifiCredentials& creds);
    void cancel();
    void delete_connection(const std::string& uuid);
    /// Report on_connectivity() for this connection from now on.
    void watch(std::optional<std::string> uuid);

    struct Impl;

  private:
    explicit Nm(std::unique_ptr<Impl> impl);
    std::unique_ptr<Impl> impl_;
};

} // namespace keymaker::gateway::glib
