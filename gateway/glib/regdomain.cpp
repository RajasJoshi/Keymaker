#include "regdomain.hpp"

#include "keymaker/bytes.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cerrno>
#include <cstring>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <linux/nl80211.h>
#include <optional>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <utility>

namespace keymaker::gateway::glib {

namespace {

constexpr std::size_t kNlHdr = 16;  // struct nlmsghdr
constexpr std::size_t kGenlHdr = 4; // struct genlmsghdr
constexpr std::size_t kAttrHdr = 4; // struct nlattr

template <class T> void put(Bytes& b, T v) {
    const auto raw = std::bit_cast<std::array<std::uint8_t, sizeof(T)>>(v); // netlink uses host byte order
    b.insert(b.end(), raw.begin(), raw.end());
}

template <class T> std::optional<T> get(ByteView b, std::size_t at) {
    if (at + sizeof(T) > b.size()) {
        return std::nullopt;
    }
    std::array<std::uint8_t, sizeof(T)> raw{};
    const ByteView src = b.subspan(at, sizeof(T));
    std::ranges::copy(src, raw.begin());
    return std::bit_cast<T>(raw);
}

void pad4(Bytes& b) {
    while (b.size() % 4 != 0) {
        b.push_back(0);
    }
}

/// A generic-netlink request with one NUL-terminated string attribute.
Bytes request(std::uint16_t family, std::uint8_t cmd, std::uint8_t version, std::uint16_t attr, std::string_view str,
              std::uint32_t seq) {
    Bytes m;
    put<std::uint32_t>(m, 0); // length, filled in below
    put<std::uint16_t>(m, family);
    put<std::uint16_t>(m, NLM_F_REQUEST | NLM_F_ACK);
    put<std::uint32_t>(m, seq);
    put<std::uint32_t>(m, 0); // port id: the kernel assigns it
    m.push_back(cmd);
    m.push_back(version);
    put<std::uint16_t>(m, 0);
    put<std::uint16_t>(m, static_cast<std::uint16_t>(kAttrHdr + str.size() + 1));
    put<std::uint16_t>(m, attr);
    m.insert(m.end(), str.begin(), str.end());
    m.push_back(0);
    pad4(m);
    const auto len = std::bit_cast<std::array<std::uint8_t, 4>>(static_cast<std::uint32_t>(m.size()));
    std::ranges::copy(len, m.begin());
    return m;
}

class Socket {
  public:
    Socket() : fd_(::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC)) {}
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;
    Socket(Socket&&) = delete;
    Socket& operator=(Socket&&) = delete;
    ~Socket() {
        if (fd_ >= 0) {
            (void)::close(fd_);
        }
    }
    [[nodiscard]] bool valid() const noexcept { return fd_ >= 0; }

    /// Send `req`, return the first reply message.
    [[nodiscard]] Result<Bytes> exchange(const Bytes& req) const {
        if (std::cmp_not_equal(::send(fd_, req.data(), req.size(), 0), req.size())) {
            return fail(ErrorKind::Io,
                        std::string("netlink send: ") + std::strerror(errno)); // NOLINT(concurrency-mt-unsafe)
        }
        Bytes buf(8192);
        const ssize_t n = ::recv(fd_, buf.data(), buf.size(), 0);
        if (std::cmp_less(n, kNlHdr)) {
            return fail(ErrorKind::Io,
                        std::string("netlink recv: ") + std::strerror(errno)); // NOLINT(concurrency-mt-unsafe)
        }
        buf.resize(static_cast<std::size_t>(n));
        return buf;
    }

  private:
    int fd_;
};

/// For an NLMSG_ERROR reply: 0 for an ACK, otherwise the negative errno.
std::optional<int> error_code(ByteView reply) {
    if (get<std::uint16_t>(reply, 4) != std::optional<std::uint16_t>(NLMSG_ERROR)) {
        return std::nullopt;
    }
    return get<std::int32_t>(reply, kNlHdr);
}

} // namespace

keymaker::Status set_regulatory_domain(std::string_view country) {
    if (country.size() != 2) {
        return fail(ErrorKind::Invalid, "country must be two letters");
    }
    const Socket sock;
    if (!sock.valid()) {
        return fail(ErrorKind::Io,
                    std::string("netlink socket: ") + std::strerror(errno)); // NOLINT(concurrency-mt-unsafe)
    }
    // 1. Resolve the nl80211 family id.
    auto reply = sock.exchange(request(GENL_ID_CTRL, CTRL_CMD_GETFAMILY, 1, CTRL_ATTR_FAMILY_NAME, "nl80211", 1));
    if (!reply) {
        return fail(reply.error());
    }
    if (const auto e = error_code(*reply); e && *e != 0) {
        return fail(ErrorKind::Io, "nl80211 is not available (no Wi-Fi driver loaded?)");
    }
    std::optional<std::uint16_t> family;
    for (std::size_t at = kNlHdr + kGenlHdr; at + kAttrHdr <= reply->size();) {
        const auto len = get<std::uint16_t>(*reply, at);
        const auto type = get<std::uint16_t>(*reply, at + 2);
        if (!len || !type || *len < kAttrHdr) {
            break;
        }
        if ((*type & NLA_TYPE_MASK) == CTRL_ATTR_FAMILY_ID) {
            family = get<std::uint16_t>(*reply, at + kAttrHdr);
            break;
        }
        at += (static_cast<std::size_t>(*len) + 3U) & ~std::size_t{3};
    }
    if (!family) {
        return fail(ErrorKind::Io, "nl80211 family id not found");
    }
    // 2. Request the regulatory domain and wait for the ACK.
    reply = sock.exchange(request(*family, NL80211_CMD_REQ_SET_REG, 0, NL80211_ATTR_REG_ALPHA2, country, 2));
    if (!reply) {
        return fail(reply.error());
    }
    const auto e = error_code(*reply);
    if (!e || *e != 0) {
        return fail(ErrorKind::Io, std::string("set regulatory domain: ") +
                                       std::strerror(e ? -*e : EIO)); // NOLINT(concurrency-mt-unsafe)
    }
    return {};
}

} // namespace keymaker::gateway::glib
