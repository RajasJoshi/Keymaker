#include "keymaker/cli/radio.hpp"
#include "keymaker/constants.hpp"
#include "keymaker/link/sim.hpp"

#include <string>
#include <thread>

namespace keymaker::cli {

namespace {

class SimConnection final : public Connection {
  public:
    explicit SimConnection(std::unique_ptr<link::sim::SimCentralConn> conn) : conn_(std::move(conn)) {}
    [[nodiscard]] std::size_t mtu() const noexcept override { return conn_->mtu(); }
    keymaker::Status write(ByteView chunk) override { return conn_->write(chunk); }
    Result<std::optional<Bytes>> next_notification(std::chrono::milliseconds timeout) override {
        if (auto t = conn_->set_receive_timeout(timeout); !t) {
            return fail(t.error());
        }
        auto n = conn_->next_notification();
        if (!n) {
            return std::optional<Bytes>{}; // timeout or broken socket: no answer
        }
        return n;
    }
    Result<std::optional<Bytes>> read_info() override { return std::optional<Bytes>{}; }

  private:
    std::unique_ptr<link::sim::SimCentralConn> conn_;
};

std::optional<std::uint16_t> port_of(const std::vector<std::uint16_t>& ports, std::string_view device_id) {
    const std::string name = std::string(kNamePrefix) + std::string(device_id);
    for (const auto& d : link::sim::scan(ports, std::chrono::milliseconds(500))) {
        if (d.name == name) {
            return d.port;
        }
    }
    return std::nullopt;
}

} // namespace

Result<std::optional<int>> SimRadio::find(std::string_view device_id, std::chrono::milliseconds timeout) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    for (;;) {
        if (port_of(ports_, device_id)) {
            return std::optional<int>(0);
        }
        if (std::chrono::steady_clock::now() >= deadline) {
            return std::optional<int>{};
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
}

Result<std::unique_ptr<Connection>> SimRadio::connect(std::string_view device_id) {
    const auto port = port_of(ports_, device_id);
    if (!port) {
        return fail(ErrorKind::Io, "Teton-" + std::string(device_id) + " not found");
    }
    auto conn = link::sim::connect(*port);
    if (!conn) {
        return fail(conn.error());
    }
    return std::unique_ptr<Connection>(std::make_unique<SimConnection>(std::move(*conn)));
}

} // namespace keymaker::cli
