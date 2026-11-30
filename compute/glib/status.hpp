// Status interface for the compute's own application (ARCHITECTURE §3,
// COMPUTE.md §8): D-Bus service, state file, systemd target.
#pragma once

#include "keymaker/compute/agent.hpp"
#include "keymaker/error.hpp"

#include <filesystem>
#include <gio/gio.h>
#include <memory>
#include <string>

namespace keymaker::compute::glib {

inline constexpr const char* kStatusName = "com.example.Keymaker1"; // demo name (ARCHITECTURE §3.2)
inline constexpr const char* kStatusPath = "/com/example/Keymaker1";
inline constexpr const char* kStatusInterface = "com.example.Keymaker1";
inline constexpr const char* kAdminGroup = "keymaker-admin";

class StatusEvents {
  public:
    StatusEvents() = default;
    StatusEvents(const StatusEvents&) = delete;
    StatusEvents& operator=(const StatusEvents&) = delete;
    StatusEvents(StatusEvents&&) = delete;
    StatusEvents& operator=(StatusEvents&&) = delete;
    virtual ~StatusEvents() = default;

    /// An authorised caller asked for Reset() (already checked).
    virtual void on_reset_requested() = 0;
    /// An authorised caller asked for OpenSetupWindow() (already checked).
    virtual void on_open_window_requested() = 0;
};

class StatusService {
  public:
    static Result<std::unique_ptr<StatusService>> create(GDBusConnection* bus, StatusEvents& events,
                                                         std::filesystem::path state_file, std::string version);
    StatusService(const StatusService&) = delete;
    StatusService& operator=(const StatusService&) = delete;
    StatusService(StatusService&&) = delete;
    StatusService& operator=(StatusService&&) = delete;
    ~StatusService();

    /// Update the properties (PropertiesChanged), the state file and, on
    /// becoming provisioned, start keymaker-provisioned.target.
    void publish(const StatusSnapshot& status);

    struct Impl;

  private:
    explicit StatusService(std::unique_ptr<Impl> impl);
    std::unique_ptr<Impl> impl_;
};

/// True if `uid` may call Reset() or OpenSetupWindow(): root or a member of keymaker-admin. The
/// D-Bus policy already limits who can call; this is the agent's own check.
bool may_reset(std::uint32_t uid);

} // namespace keymaker::compute::glib
