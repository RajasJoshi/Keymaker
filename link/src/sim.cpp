#include "keymaker/link/sim.hpp"

#include "keymaker/constants.hpp"

#include <arpa/inet.h>
#include <array>
#include <cerrno>
#include <cstring>
#include <limits>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <nlohmann/json.hpp>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <utility>

namespace keymaker::link::sim {

namespace {

constexpr std::uint8_t kAdvert = 'A';
constexpr std::uint8_t kWrite = 'W';
constexpr std::uint8_t kNotify = 'N';
constexpr std::size_t kMaxFrame = 4096; // well above any ATT payload

std::string errno_text(std::string_view what) {
    return std::string(what) + ": " + std::strerror(errno); // NOLINT(concurrency-mt-unsafe)
}

sockaddr_in loopback(std::uint16_t port) {
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return a;
}

// The sockets API takes a generic sockaddr*; this is the standard, safe use.
sockaddr* as_sockaddr(sockaddr_in& a) noexcept {
    return reinterpret_cast<sockaddr*>(&a); // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
}

keymaker::Status write_all(int fd, ByteView data) {
    while (!data.empty()) {
        const ssize_t n = ::send(fd, data.data(), data.size(), MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return fail(ErrorKind::Io, errno_text("send"));
        }
        data = data.subspan(static_cast<std::size_t>(n));
    }
    return {};
}

/// Read exactly buf.size() bytes. Returns false on clean EOF before any byte.
Result<bool> read_exact(int fd, std::span<std::uint8_t> buf) {
    std::size_t got = 0;
    while (got < buf.size()) {
        const auto rest = buf.subspan(got);
        const ssize_t n = ::recv(fd, rest.data(), rest.size(), 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return fail(ErrorKind::Io, errno_text("recv"));
        }
        if (n == 0) {
            if (got == 0) {
                return false;
            }
            return fail(ErrorKind::Io, "connection closed mid-frame");
        }
        got += static_cast<std::size_t>(n);
    }
    return true;
}

keymaker::Status write_frame(int fd, std::uint8_t kind, ByteView payload) {
    if (payload.size() > kMaxFrame) {
        return fail(ErrorKind::Io, "frame too large");
    }
    Bytes f;
    f.reserve(3 + payload.size());
    f.push_back(kind);
    f.push_back(static_cast<std::uint8_t>(payload.size() >> 8U));
    f.push_back(static_cast<std::uint8_t>(payload.size()));
    f.insert(f.end(), payload.begin(), payload.end());
    return write_all(fd, f);
}

struct Frame {
    std::uint8_t kind;
    Bytes payload;
};

/// Read one frame; nullopt on clean EOF.
Result<std::optional<Frame>> read_frame(int fd) {
    std::array<std::uint8_t, 3> head{};
    auto ok = read_exact(fd, head);
    if (!ok) {
        return fail(ok.error());
    }
    if (!*ok) {
        return std::optional<Frame>{};
    }
    const std::size_t len = (std::size_t{head[1]} << 8U) | head[2];
    if (len > kMaxFrame) {
        return fail(ErrorKind::Io, "frame too large");
    }
    Frame f{.kind = head[0], .payload = Bytes(len)};
    if (len != 0) {
        auto body = read_exact(fd, f.payload);
        if (!body) {
            return fail(body.error());
        }
        if (!*body) {
            return fail(ErrorKind::Io, "connection closed mid-frame");
        }
    }
    return std::optional<Frame>(std::move(f));
}

void set_nodelay(int fd) {
    const int one = 1;
    (void)::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
}

void set_timeout(int fd, std::chrono::milliseconds t) {
    timeval tv{};
    tv.tv_sec = static_cast<time_t>(t.count() / 1000);
    tv.tv_usec = static_cast<suseconds_t>((t.count() % 1000) * 1000);
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
}

Result<Fd> connect_loopback(std::uint16_t port, std::chrono::milliseconds timeout) {
    Fd fd(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    if (!fd.valid()) {
        return fail(ErrorKind::Io, errno_text("socket"));
    }
    set_timeout(fd.get(), timeout);
    sockaddr_in a = loopback(port);
    if (::connect(fd.get(), as_sockaddr(a), sizeof a) != 0) {
        return fail(ErrorKind::Io, errno_text("connect"));
    }
    set_nodelay(fd.get());
    return fd;
}

struct Advert {
    std::string name;
    std::size_t mtu;
};

std::optional<Advert> parse_advert(ByteView payload) {
    const auto j = nlohmann::json::parse(payload.begin(), payload.end(), nullptr, false);
    if (j.is_discarded() || !j.is_object() || !j.contains("name") || !j.contains("service") || !j.contains("mtu") ||
        !j["name"].is_string() || !j["service"].is_string() || !j["mtu"].is_number_unsigned()) {
        return std::nullopt;
    }
    if (j["service"].get<std::string>() != uuids::kService) {
        return std::nullopt;
    }
    const auto mtu = j["mtu"].get<std::uint64_t>();
    if (mtu < chunk::kMinMtu || mtu > 517) {
        return std::nullopt;
    }
    return Advert{.name = j["name"].get<std::string>(), .mtu = static_cast<std::size_t>(mtu)};
}

} // namespace

// ------------------------------------------------------------------ Fd

Fd::Fd(Fd&& o) noexcept : fd_(std::exchange(o.fd_, -1)) {}
Fd& Fd::operator=(Fd&& o) noexcept {
    if (this != &o) {
        if (fd_ >= 0) {
            ::close(fd_);
        }
        fd_ = std::exchange(o.fd_, -1);
    }
    return *this;
}
Fd::~Fd() {
    if (fd_ >= 0) {
        ::close(fd_);
    }
}

// ------------------------------------------------------------------ peripheral

SimPeripheral::SimPeripheral(Fd fd, std::uint16_t port, Bytes advert, std::size_t mtu, std::shared_ptr<Capture> capture)
    : listener_(std::move(fd)), port_(port), advert_(std::move(advert)), mtu_(mtu), capture_(std::move(capture)) {}

Result<SimPeripheral> SimPeripheral::bind(std::uint16_t port, std::string name, std::size_t mtu,
                                          std::shared_ptr<Capture> capture) {
    if (mtu < chunk::kMinMtu || mtu > 517) {
        return fail(ErrorKind::Invalid, "MTU must be 23..517");
    }
    Fd fd(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    if (!fd.valid()) {
        return fail(ErrorKind::Io, errno_text("socket"));
    }
    const int one = 1;
    (void)::setsockopt(fd.get(), SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    sockaddr_in a = loopback(port);
    if (::bind(fd.get(), as_sockaddr(a), sizeof a) != 0 || ::listen(fd.get(), 8) != 0) {
        return fail(ErrorKind::Io, errno_text("bind/listen"));
    }
    socklen_t len = sizeof a;
    if (::getsockname(fd.get(), as_sockaddr(a), &len) != 0) {
        return fail(ErrorKind::Io, errno_text("getsockname"));
    }
    nlohmann::ordered_json adv;
    adv["name"] = std::move(name);
    adv["service"] = std::string(uuids::kService);
    adv["mtu"] = mtu;
    const std::string s = adv.dump();
    return SimPeripheral(std::move(fd), ntohs(a.sin_port), Bytes(s.begin(), s.end()), mtu, std::move(capture));
}

Result<std::unique_ptr<SimPeripheralConn>> SimPeripheral::accept() {
    for (;;) {
        Fd c(::accept4(listener_.get(), nullptr, nullptr, SOCK_CLOEXEC));
        if (!c.valid()) {
            if (errno == EINTR) {
                continue;
            }
            return fail(ErrorKind::Io, errno_text("accept"));
        }
        set_nodelay(c.get());
        if (const auto ok = write_frame(c.get(), kAdvert, advert_); !ok) {
            continue; // scanner already gone
        }
        return std::make_unique<SimPeripheralConn>(std::move(c), mtu_, capture_);
    }
}

SimPeripheralConn::SimPeripheralConn(Fd fd, std::size_t mtu, std::shared_ptr<Capture> capture)
    : fd_(std::move(fd)), mtu_(mtu), capture_(std::move(capture)) {}

Result<std::optional<Bytes>> SimPeripheralConn::next_write() {
    for (;;) {
        auto f = read_frame(fd_.get());
        if (!f) {
            return fail(f.error());
        }
        std::optional<Frame>& frame = *f;
        if (!frame.has_value()) {
            return std::optional<Bytes>{}; // peer closed
        }
        if (frame->kind == kWrite) {
            if (capture_) {
                capture_->record("C->D", frame->payload);
            }
            return std::optional<Bytes>(std::move(frame->payload));
        }
    }
}

keymaker::Status SimPeripheralConn::notify(ByteView chunk) {
    if (capture_) {
        capture_->record("D->C", chunk);
    }
    return write_frame(fd_.get(), kNotify, chunk);
}

// ------------------------------------------------------------------ central

SimCentralConn::SimCentralConn(Fd fd, std::size_t mtu, std::string name)
    : fd_(std::move(fd)), mtu_(mtu), name_(std::move(name)) {}

keymaker::Status SimCentralConn::write(ByteView chunk) {
    return write_frame(fd_.get(), kWrite, chunk);
}

keymaker::Status SimCentralConn::set_receive_timeout(std::chrono::milliseconds timeout) {
    const auto ms = timeout.count();
    timeval tv{.tv_sec = static_cast<time_t>(ms / 1000), .tv_usec = static_cast<suseconds_t>((ms % 1000) * 1000)};
    if (::setsockopt(fd_.get(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) != 0) {
        return fail(ErrorKind::Io, "setsockopt SO_RCVTIMEO failed");
    }
    return {};
}

Result<std::optional<Bytes>> SimCentralConn::next_notification() {
    for (;;) {
        auto f = read_frame(fd_.get());
        if (!f) {
            return fail(f.error());
        }
        std::optional<Frame>& frame = *f;
        if (!frame.has_value()) {
            return std::optional<Bytes>{}; // peer closed
        }
        if (frame->kind == kNotify) {
            return std::optional<Bytes>(std::move(frame->payload));
        }
    }
}

std::vector<Discovered> scan(const std::vector<std::uint16_t>& ports, std::chrono::milliseconds timeout) {
    std::vector<Discovered> found;
    for (const std::uint16_t port : ports) {
        auto fd = connect_loopback(port, timeout);
        if (!fd) {
            continue;
        }
        auto f = read_frame(fd->get());
        if (!f) {
            continue;
        }
        const std::optional<Frame>& frame = *f;
        if (!frame.has_value() || frame->kind != kAdvert) {
            continue;
        }
        if (auto adv = parse_advert(frame->payload); adv.has_value()) {
            found.push_back(Discovered{.name = std::move(adv->name), .port = port});
        }
    }
    return found;
}

Result<std::unique_ptr<SimCentralConn>> connect(std::uint16_t port) {
    auto fd = connect_loopback(port, std::chrono::seconds(30));
    if (!fd) {
        return fail(fd.error());
    }
    auto f = read_frame(fd->get());
    if (!f) {
        return fail(f.error());
    }
    const std::optional<Frame>& frame = *f;
    if (!frame.has_value() || frame->kind != kAdvert) {
        return fail(ErrorKind::Io, "not a Keymaker gateway");
    }
    auto adv = parse_advert(frame->payload);
    if (!adv.has_value()) {
        return fail(ErrorKind::Io, "not a Keymaker gateway");
    }
    return std::make_unique<SimCentralConn>(std::move(*fd), adv->mtu, std::move(adv->name));
}

} // namespace keymaker::link::sim
