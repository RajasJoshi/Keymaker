#include "keymaker/cli/engine.hpp"

#include "keymaker/chunk.hpp"

#include <ctime>
#include <memory>
#include <string_view>
#include <utility>

namespace keymaker::cli {

namespace {

Failure failure(std::string code, std::string detail = {}) {
    return Failure{.code = std::move(code),
                   .attempts_left = std::nullopt,
                   .retry_after = std::nullopt,
                   .ssid = std::nullopt,
                   .detail = std::move(detail),
                   .retryable = false};
}

Failure wifi_failure(std::string code, const std::string& ssid, std::string detail = {}) {
    Failure f = failure(std::move(code), std::move(detail));
    f.ssid = ssid;
    f.retryable = true;
    return f;
}

Outcome failed(Failure f) {
    return Outcome{.ok = false, .confirmed = false, .receipt = std::nullopt, .failure = std::move(f)};
}

Outcome succeeded(configurator::SignedResult r, bool confirmed) {
    return Outcome{.ok = true, .confirmed = confirmed, .receipt = std::move(r), .failure = std::nullopt};
}

/// A protocol-level error from the core, as a catalogue code.
Failure from_error(const Error& e) {
    switch (e.kind()) {
    case ErrorKind::Certificate:
    case ErrorKind::BadSignature:
        return failure("not_genuine", e.message());
    case ErrorKind::WrongDevice:
        return failure("wrong_device", e.message());
    case ErrorKind::WrongCode:
        return failure("auth_failed", e.message());
    case ErrorKind::Version:
        return failure("version", e.message());
    case ErrorKind::Io:
        return failure("link_lost", e.message());
    default:
        return failure("protocol", e.message());
    }
}

/// An error the gateway reported (PROTOCOL §7.5, §8), as a catalogue code.
Failure from_device_error(const configurator::DeviceErrorEvent& e) {
    const bool known = e.code == "auth_failed" || e.code == "locked_out" || e.code == "no_result";
    Failure f = failure(known ? e.code : std::string("protocol"), e.message.value_or(e.code));
    f.attempts_left = e.attempts_left;
    f.retry_after = e.retry_after;
    return f;
}

/// "busy" in INFO: someone else is setting this gateway up (PROTOCOL §2.3).
bool info_says_busy(ByteView info) {
    return as_chars(info).contains(R"("state":"busy")");
}

/// Codes after which reconnecting cannot help.
bool final_code(std::string_view code) {
    return code == "auth_failed" || code == "locked_out" || code == "not_genuine" || code == "wrong_device";
}

} // namespace

struct Engine::Session {
    std::unique_ptr<Connection> conn;
    std::unique_ptr<configurator::ConfiguratorSession> cfg;
    chunk::Reassembler rx;

    [[nodiscard]] keymaker::Status send(ByteView msg) const {
        auto pieces = chunk::split(msg, conn->mtu());
        if (!pieces) {
            return fail(pieces.error());
        }
        for (const Bytes& p : *pieces) {
            if (auto w = conn->write(p); !w) {
                return fail(ErrorKind::Io, "write failed: " + w.error().message());
            }
        }
        return {};
    }

    /// Seal-and-send a request built by the configurator session.
    [[nodiscard]] keymaker::Status request(const Result<Bytes>& msg) const {
        if (!msg) {
            return fail(msg.error());
        }
        return send(*msg);
    }

    /// The next whole message from the gateway, through the configurator session.
    Result<configurator::ConfigEvent> next(std::chrono::milliseconds timeout) {
        for (;;) {
            auto chunk = conn->next_notification(timeout);
            if (!chunk) {
                return fail(ErrorKind::Io, chunk.error().message());
            }
            const std::optional<Bytes>& got = *chunk;
            if (!got.has_value()) {
                return fail(ErrorKind::Io, "the gateway stopped answering");
            }
            auto msg = rx.push(*got);
            if (!msg) {
                return fail(msg.error());
            }
            if (const std::optional<Bytes>& whole = *msg; whole.has_value()) {
                return cfg->handle(*whole);
            }
        }
    }

    /// Skip status updates; return the first other event.
    Result<configurator::ConfigEvent> next_skipping_status(std::chrono::milliseconds timeout) {
        for (;;) {
            auto ev = next(timeout);
            if (!ev || !std::holds_alternative<configurator::StatusEvent>(*ev)) {
                return ev;
            }
        }
    }

    /// finish, then wait for bye: true when the gateway confirmed (PROTOCOL §7.4).
    bool finish(std::chrono::milliseconds timeout) {
        if (!request(cfg->request_finish())) {
            return false;
        }
        auto bye = next(timeout);
        return bye.has_value() && std::holds_alternative<configurator::ByeEvent>(*bye);
    }
};

Engine::Engine(Radio& radio, cert::TrustAnchor anchor, EngineConfig cfg, std::function<std::uint64_t()> now)
    : radio_(radio), anchor_(std::move(anchor)), cfg_(cfg), now_(std::move(now)) {
    if (!now_) {
        now_ = [] { return static_cast<std::uint64_t>(std::time(nullptr)); };
    }
}

std::optional<Failure> Engine::open_session(const Label& label, Ui& ui, Session& s) {
    ui.on_event(Authenticating{});
    auto conn = radio_.connect(label.device_id);
    if (!conn) {
        return failure("connect_failed", conn.error().message());
    }
    s.conn = std::move(*conn);
    s.rx.reset();
    if (auto info = s.conn->read_info(); info) {
        if (const std::optional<Bytes>& bytes = *info; bytes.has_value() && info_says_busy(*bytes)) {
            return failure("busy");
        }
    }
    // scrypt runs here (about 0.3 s): the setup code never leaves this process.
    auto [session, m1] = configurator::ConfiguratorSession::start(anchor_, label, now_());
    s.cfg = std::make_unique<configurator::ConfiguratorSession>(std::move(session));
    if (auto sent = s.send(m1); !sent) {
        return failure("link_lost", sent.error().message());
    }
    for (;;) {
        auto ev = s.next(cfg_.reply_timeout);
        if (!ev) {
            return from_error(ev.error());
        }
        if (const auto* m4 = std::get_if<configurator::SendBytes>(&*ev)) {
            if (auto sent = s.send(m4->bytes); !sent) {
                return failure("link_lost", sent.error().message());
            }
        } else if (std::holds_alternative<configurator::Authenticated>(*ev)) {
            return std::nullopt;
        } else if (const auto* err = std::get_if<configurator::DeviceErrorEvent>(&*ev)) {
            return from_device_error(*err);
        } else if (!std::holds_alternative<configurator::Pending>(*ev)) {
            return failure("protocol", "unexpected message during the handshake");
        }
    }
}

std::expected<Engine::NetChoice, Failure> Engine::pick_network(const Job& job, Ui& ui, Session& s) const {
    if (auto sent = s.request(s.cfg->request_scan()); !sent) {
        return std::unexpected(failure("link_lost", sent.error().message()));
    }
    auto ev = s.next(cfg_.reply_timeout);
    if (!ev) {
        return std::unexpected(from_error(ev.error()));
    }
    const auto* nets = std::get_if<configurator::NetworksEvent>(&*ev);
    if (nets == nullptr) {
        return std::unexpected(failure("protocol", "expected the network list"));
    }
    NetChoice net;
    if (job.ssid) {
        net.ssid = *job.ssid;
        for (const auto& n : nets->networks) {
            if (n.ssid == net.ssid) {
                ui.on_event(NetworkSeen{.ssid = n.ssid, .signal = n.signal});
                break;
            }
        }
    } else if (auto chosen = ui.choose_network(nets->networks)) {
        net.ssid = std::move(*chosen);
    } else {
        return std::unexpected(failure("cancelled"));
    }
    std::optional<Security> security = job.security;
    for (const auto& n : nets->networks) {
        if (n.ssid == net.ssid && !security) {
            security = n.security;
        }
    }
    if (!security && !job.hidden) {
        Failure f = failure("network_not_found");
        f.ssid = net.ssid;
        return std::unexpected(std::move(f));
    }
    net.security = security.value_or(Security::Wpa2); // a hidden network the scan cannot show
    return net;
}

std::expected<configurator::SignedResult, Failure> Engine::join(const Job& job, const NetChoice& net, Ui& ui,
                                                                Session& s) const {
    for (;;) {
        Secret psk("");
        if (net.security != Security::Open) {
            auto typed = ui.password(net.ssid);
            if (!typed) {
                return std::unexpected(failure("cancelled"));
            }
            psk = std::move(*typed);
        }
        const WifiCredentials creds{.ssid = net.ssid,
                                    .psk = std::move(psk),
                                    .security = net.security,
                                    .hidden = job.hidden,
                                    .country = job.country};
        std::optional<Failure> retryable;
        if (auto req = s.cfg->request_set_wifi(creds); !req) {
            retryable = wifi_failure("invalid_credentials", net.ssid, req.error().message());
        } else {
            if (auto sent = s.send(*req); !sent) {
                return std::unexpected(failure("link_lost", sent.error().message()));
            }
            ui.on_event(Connecting{net.ssid});
            auto ev = s.next_skipping_status(cfg_.wifi_timeout);
            if (!ev) {
                return std::unexpected(from_error(ev.error()));
            }
            if (auto* r = std::get_if<configurator::ResultEvent>(&*ev)) {
                if (r->result.body.ok) {
                    return std::move(r->result);
                }
                const FailureReason why = r->result.body.reason.value_or(FailureReason::DeviceError);
                retryable = wifi_failure(std::string(to_string(why)), net.ssid);
            } else if (const auto* err = std::get_if<configurator::DeviceErrorEvent>(&*ev);
                       err != nullptr && err->code == "bad_request") {
                retryable = wifi_failure("invalid_credentials", net.ssid, err->message.value_or(""));
            } else {
                return std::unexpected(failure("protocol", "unexpected answer to set_wifi"));
            }
        }
        ui.on_event(WifiFailed{*retryable});
        if (!ui.retry(*retryable)) {
            return std::unexpected(std::move(*retryable));
        }
    }
}

Outcome Engine::run(const Job& job, Ui& ui) {
    const std::string& id = job.label.device_id;
    ui.on_event(Scanning{id});
    auto found = radio_.find(id, cfg_.find_timeout);
    if (!found) {
        return failed(failure("connect_failed", found.error().message()));
    }
    const std::optional<int>& rssi = *found;
    if (!rssi.has_value()) {
        return failed(failure("not_found"));
    }
    ui.on_event(Found{.device_id = id, .rssi = *rssi});

    Session s;
    if (auto f = open_session(job.label, ui, s)) {
        return failed(std::move(*f));
    }
    ui.on_event(Authenticated{id});
    auto net = pick_network(job, ui, s);
    if (!net) {
        return failed(std::move(net.error()));
    }
    auto receipt = join(job, *net, ui, s);
    if (!receipt) {
        return failed(std::move(receipt.error()));
    }
    // finish acknowledges the verified success; only then does the gateway commit.
    if (s.finish(cfg_.bye_timeout)) {
        return succeeded(std::move(*receipt), true);
    }
    s.conn.reset(); // disconnect before reconnecting
    return confirm_after_lost_link(job, ui, std::move(*receipt));
}

Outcome Engine::confirm_after_lost_link(const Job& job, Ui& ui, configurator::SignedResult receipt) {
    ui.on_event(Reconnecting{});
    const std::string& id = job.label.device_id;
    for (int attempt = 0; attempt < cfg_.reconnect_attempts; ++attempt) {
        auto found = radio_.find(id, cfg_.find_timeout);
        if (found && !found->has_value()) {
            // A gateway with a pending join keeps advertising; one that is gone
            // most likely committed and only the bye was lost.
            return succeeded(std::move(receipt), false);
        }
        if (!found) {
            continue;
        }
        Session s;
        if (auto f = open_session(job.label, ui, s)) {
            if (final_code(f->code)) {
                return failed(std::move(*f));
            }
            continue; // radio trouble: try again
        }
        if (!s.request(s.cfg->request_get_result())) {
            continue;
        }
        auto ev = s.next(cfg_.reply_timeout);
        if (!ev) {
            continue;
        }
        if (const auto* err = std::get_if<configurator::DeviceErrorEvent>(&*ev)) {
            return failed(failure(err->code == "no_result" ? "rolled_back" : "protocol", err->code));
        }
        auto* r = std::get_if<configurator::ResultEvent>(&*ev);
        if (r == nullptr || !r->result.body.ok) {
            return failed(failure("rolled_back", "the gateway no longer holds a successful result"));
        }
        receipt = std::move(r->result);
        if (s.finish(cfg_.bye_timeout)) {
            return succeeded(std::move(receipt), true);
        }
    }
    return failed(failure("unconfirmed", "the gateway did not confirm; it rolls back after its 5-minute fail-safe"));
}

} // namespace keymaker::cli
