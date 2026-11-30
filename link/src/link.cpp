#include "keymaker/link/link.hpp"

namespace keymaker::link {

keymaker::Status central_send(CentralLink& link, ByteView msg) {
    auto chunks = chunk::split(msg, link.mtu());
    if (!chunks) {
        return fail(chunks.error());
    }
    for (const Bytes& c : *chunks) {
        if (auto r = link.write(c); !r) {
            return r;
        }
    }
    return {};
}

Result<std::optional<Bytes>> central_recv(CentralLink& link, chunk::Reassembler& r) {
    for (;;) {
        auto c = link.next_notification();
        if (!c) {
            return fail(c.error());
        }
        const std::optional<Bytes>& got = *c;
        if (!got.has_value()) {
            return std::optional<Bytes>{}; // link closed
        }
        auto m = r.push(*got);
        if (!m) {
            return fail(m.error());
        }
        if (*m) {
            return m;
        }
    }
}

keymaker::Status peripheral_send(PeripheralLink& link, ByteView msg) {
    auto chunks = chunk::split(msg, link.mtu());
    if (!chunks) {
        return fail(chunks.error());
    }
    for (const Bytes& c : *chunks) {
        if (auto r = link.notify(c); !r) {
            return r;
        }
    }
    return {};
}

Result<std::optional<Bytes>> peripheral_recv(PeripheralLink& link, chunk::Reassembler& r) {
    for (;;) {
        auto c = link.next_write();
        if (!c) {
            return fail(c.error());
        }
        const std::optional<Bytes>& got = *c;
        if (!got.has_value()) {
            return std::optional<Bytes>{}; // link closed
        }
        auto m = r.push(*got);
        if (!m) {
            return fail(m.error());
        }
        if (*m) {
            return m;
        }
    }
}

} // namespace keymaker::link
