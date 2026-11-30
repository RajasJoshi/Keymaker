// Compute lifecycle state and where it is persisted (docs/COMPUTE.md §3, §7).
#pragma once

#include "keymaker/error.hpp"
#include "keymaker/wifi.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace keymaker::compute {

/// The device states of PROTOCOL §9.
enum class LifecycleState : std::uint8_t { Unprovisioned, Provisioned, Offline };

std::string_view to_string(LifecycleState s) noexcept;
std::optional<LifecycleState> lifecycle_from_string(std::string_view s) noexcept;

/// What survives a reboot (/var/lib/keymaker/state.json). No secrets: the
/// Wi-Fi password lives only in NetworkManager's root-only connection file.
struct PersistentState {
    LifecycleState state = LifecycleState::Unprovisioned;
    /// The NetworkManager connection Keymaker created (the only one it touches).
    std::optional<std::string> connection_uuid;
    /// Regulatory domain to re-apply at boot (PROTOCOL §7.2).
    std::optional<std::string> country;
    /// The last signed result body sent to a configurator.
    std::optional<ResultBody> last_result;
    /// A connection that joined but was not yet confirmed with `finish`
    /// (PROTOCOL §7.4). Persisted only so a reboot can delete it.
    std::optional<std::string> pending_uuid;

    bool operator==(const PersistentState&) const = default;
};

/// Where PersistentState lives. save() must be atomic and durable. load()
/// returns a fresh state when nothing was saved yet and an error when the
/// stored state is damaged.
class StateStore {
  public:
    StateStore() = default;
    StateStore(const StateStore&) = delete;
    StateStore& operator=(const StateStore&) = delete;
    StateStore(StateStore&&) = delete;
    StateStore& operator=(StateStore&&) = delete;
    virtual ~StateStore() = default;

    virtual Result<PersistentState> load() = 0;
    virtual keymaker::Status save(const PersistentState& state) = 0;
};

/// In-memory store, for tests.
class MemoryStateStore final : public StateStore {
  public:
    PersistentState state;
    Result<PersistentState> load() override { return state; }
    keymaker::Status save(const PersistentState& s) override {
        state = s;
        return {};
    }
};

} // namespace keymaker::compute
