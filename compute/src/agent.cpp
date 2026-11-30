#include "keymaker/compute/agent.hpp"

#include "keymaker/constants.hpp"

#include <algorithm>
#include <utility>

namespace keymaker::compute {

namespace {

/// Scan results shown to a configurator (PROTOCOL §7.1): hidden networks and
/// other Teton computes are omitted, strongest first, capped so the message
/// stays far below kMaxMessage.
constexpr std::size_t kMaxNetworks = 40;

WifiOutcome failed(FailureReason reason) {
    WifiOutcome o;
    o.reason = reason;
    return o;
}

std::vector<Network> listed_networks(const std::vector<Network>& all) {
    std::vector<Network> out;
    for (const Network& n : all) {
        if (!n.ssid.empty() && !n.ssid.starts_with(kNamePrefix)) {
            out.push_back(n);
        }
    }
    std::ranges::stable_sort(out, [](const Network& a, const Network& b) { return a.signal > b.signal; });
    if (out.size() > kMaxNetworks) {
        out.resize(kMaxNetworks);
    }
    return out;
}

} // namespace

std::string_view to_string(LifecycleState s) noexcept {
    switch (s) {
    case LifecycleState::Unprovisioned:
        return "unprovisioned";
    case LifecycleState::Provisioned:
        return "provisioned";
    case LifecycleState::Offline:
        return "offline";
    }
    return "unprovisioned";
}

std::optional<LifecycleState> lifecycle_from_string(std::string_view s) noexcept {
    for (const LifecycleState st :
         {LifecycleState::Unprovisioned, LifecycleState::Provisioned, LifecycleState::Offline}) {
        if (to_string(st) == s) {
            return st;
        }
    }
    return std::nullopt;
}

Agent::Session::Session(ConnId c, std::shared_ptr<const device::DeviceIdentity> id, std::uint64_t now_ms)
    : conn(std::move(c)), dev(std::move(id)), started_ms(now_ms), last_write_ms(now_ms) {}

Agent::Agent(std::shared_ptr<const device::DeviceIdentity> id, device::AttemptStore& attempts, StateStore& store,
             std::string boot_id, Config cfg)
    : id_(std::move(id)), attempts_(attempts), store_(store), boot_id_(std::move(boot_id)), cfg_(cfg) {}

// ----------------------------------------------------------------- lifecycle

Result<Actions> Agent::start(Clock now) {
    auto loaded = store_.load();
    if (!loaded) {
        return fail(loaded.error()); // damaged state file: do not guess, do not advertise
    }
    state_ = std::move(*loaded);
    started_ = true;
    now_ms_ = now.mono_ms;
    Actions out;
    if (state_.state == LifecycleState::Unprovisioned) {
        if (state_.pending_uuid) {
            // PROTOCOL §7.4: a reboot during the fail-safe rolls back.
            out.emplace_back(DeleteWifi{.connection_uuid = *state_.pending_uuid});
            out.emplace_back(Log{.event = "rolled_back", .detail = "reboot before finish"});
            state_.pending_uuid.reset();
            state_.last_result.reset();
            persist(out);
        }
        window_until_ms_ = now.mono_ms + cfg_.setup_window_ms;
        open_window(out);
    } else {
        if (state_.country) {
            out.emplace_back(SetCountry{.country = *state_.country});
        }
        out.emplace_back(SetBluetooth{.on = false});
        // Assume down until NetworkManager reports the connection up.
        down_since_ms_ = now.mono_ms;
    }
    out.emplace_back(Log{.event = "start", .detail = std::string(to_string(state_.state))});
    out.emplace_back(Publish{.status = status()});
    return out;
}

void Agent::persist(Actions& out) {
    if (auto saved = store_.save(state_); !saved) {
        out.emplace_back(Log{.event = "state_save_failed", .detail = saved.error().message()});
    }
}

void Agent::set_state(LifecycleState st, Actions& out) {
    state_.state = st;
    persist(out);
    out.emplace_back(Log{.event = "state", .detail = std::string(to_string(st))});
}

void Agent::become_provisioned(Actions& out) {
    down_since_ms_.reset(); // the connection was just shown to work
    window_open_ = false;
    set_state(LifecycleState::Provisioned, out);
    out.emplace_back(SetAdvertising{.on = false});
    out.emplace_back(SetBluetooth{.on = false});
}

// ----------------------------------------------------------------- setup window (PROTOCOL §2.1)

std::uint64_t Agent::window_end_ms() const {
    return pending_ ? std::max(window_until_ms_, pending_->deadline_ms) : window_until_ms_;
}

void Agent::open_window(Actions& out) {
    if (window_open_) {
        return; // already open; the caller extended window_until_ms_
    }
    window_open_ = true;
    out.emplace_back(SetBluetooth{.on = true});
    if (!session_) {
        out.emplace_back(SetAdvertising{.on = true});
    }
    out.emplace_back(Log{.event = "setup_window", .detail = "open"});
}

void Agent::close_window(Actions& out) {
    if (!window_open_) {
        return;
    }
    window_open_ = false;
    out.emplace_back(SetAdvertising{.on = false});
    out.emplace_back(SetBluetooth{.on = false});
    out.emplace_back(Log{.event = "setup_window", .detail = "closed"});
    out.emplace_back(Publish{.status = status()});
}

Actions Agent::open_setup_window(Clock now) {
    now_ms_ = now.mono_ms;
    Actions out;
    if (state_.state != LifecycleState::Unprovisioned) {
        out.emplace_back(Log{.event = "setup_window", .detail = "not opened: provisioned (use reset)"});
        return out;
    }
    window_until_ms_ = std::max(window_until_ms_, now.mono_ms + cfg_.setup_window_ms);
    open_window(out);
    out.emplace_back(Publish{.status = status()});
    return out;
}

// ----------------------------------------------------------------- commit and rollback (PROTOCOL §7.4)

void Agent::roll_back(const std::string& why, Actions& out) {
    if (!pending_) {
        return;
    }
    out.emplace_back(DeleteWifi{.connection_uuid = pending_->uuid});
    out.emplace_back(Log{.event = "rolled_back", .detail = why});
    pending_.reset();
    // The pending result is dropped with it (PROTOCOL §7.4), also from the
    // status interface: LastResult must not show a success for a network
    // the compute no longer has.
    last_sent_result_.reset();
    state_.last_result.reset();
    state_.pending_uuid.reset();
    persist(out);
}

Actions Agent::reset(Clock now) {
    now_ms_ = now.mono_ms;
    Actions out;
    if (session_) {
        end_session("reset", out, true);
    }
    if (pending_ && pending_->uuid != state_.connection_uuid) {
        out.emplace_back(DeleteWifi{.connection_uuid = pending_->uuid});
    }
    pending_.reset();
    if (state_.connection_uuid) {
        out.emplace_back(DeleteWifi{.connection_uuid = *state_.connection_uuid});
    }
    state_.connection_uuid.reset();
    state_.country.reset();
    state_.last_result.reset();
    state_.pending_uuid.reset();
    last_sent_result_.reset();
    down_since_ms_.reset();
    // The attempt counter is kept on purpose: a reset must not hand out new
    // guesses (COMPUTE.md §14 Q5).
    set_state(LifecycleState::Unprovisioned, out);
    window_until_ms_ = now.mono_ms + cfg_.setup_window_ms;
    window_open_ = false; // reopen from scratch: power on and advertise again
    open_window(out);
    out.emplace_back(Publish{.status = status()});
    return out;
}

StatusSnapshot Agent::status() const {
    return StatusSnapshot{.state = state_.state,
                          .device_id = id_->device_id,
                          .session_active = session_.has_value(),
                          .setup_window_open = window_open_,
                          .last_result = state_.last_result};
}

// ----------------------------------------------------------------- connections

bool Agent::allow_pairing(const ConnId& conn) const {
    return started_ && state_.state == LifecycleState::Unprovisioned && window_open_ &&
           (!session_ || session_->conn == conn);
}

Actions Agent::on_connected(const ConnId& conn, Clock now) {
    now_ms_ = now.mono_ms;
    Actions out;
    if (!started_ || state_.state != LifecycleState::Unprovisioned || !window_open_) {
        out.emplace_back(Disconnect{.conn = conn});
        return out;
    }
    if (session_) {
        if (session_->conn != conn) {
            // PROTOCOL §2.3: refuse without notifying anything.
            out.emplace_back(Log{.event = "busy", .detail = "second central refused"});
            out.emplace_back(Disconnect{.conn = conn});
        }
        return out;
    }
    session_.emplace(conn, id_, now.mono_ms);
    out.emplace_back(SetAdvertising{.on = false});
    out.emplace_back(Log{.event = "session_start", .detail = {}});
    out.emplace_back(Publish{.status = status()});
    return out;
}

Actions Agent::on_disconnected(const ConnId& conn, Clock now) {
    now_ms_ = now.mono_ms;
    Actions out;
    if (session_ && session_->conn == conn) {
        end_session("disconnected", out, false);
    }
    return out;
}

void Agent::end_session(const std::string& reason, Actions& out, bool disconnect, bool commit) {
    if (!session_) {
        return;
    }
    if (disconnect) {
        out.emplace_back(Disconnect{.conn = session_->conn});
    }
    if (session_->pending == Pending::Wifi) {
        out.emplace_back(CancelWifi{});
    }
    const bool success = session_->success_sent;
    std::optional<std::string> uuid = session_->success_uuid;
    std::optional<std::string> country = session_->success_country;
    session_.reset();
    out.emplace_back(Log{.event = "session_end", .detail = reason});
    if (commit && success) {
        state_.connection_uuid = std::move(uuid);
        state_.country = std::move(country);
        state_.pending_uuid.reset();
        pending_.reset();
        become_provisioned(out);
        out.emplace_back(Publish{.status = status()});
        return;
    }
    if (success && uuid) {
        // Joined but never acknowledged: keep the connection, wait for the
        // configurator to come back, roll back after the fail-safe.
        if (!pending_ || pending_->uuid != *uuid) {
            pending_ = PendingJoin{.uuid = *uuid, .country = std::move(country), .deadline_ms = 0};
        }
        if (pending_->deadline_ms == 0) {
            pending_->deadline_ms = now_ms_ + cfg_.failsafe_ms;
        }
        state_.pending_uuid = pending_->uuid;
        persist(out);
        out.emplace_back(Log{.event = "pending", .detail = "no finish; rollback after the fail-safe"});
    }
    if (pending_ && now_ms_ >= pending_->deadline_ms) {
        roll_back("no finish within the fail-safe", out);
    }
    if (state_.state == LifecycleState::Unprovisioned) {
        if (now_ms_ >= window_end_ms()) {
            close_window(out);
        } else {
            out.emplace_back(SetAdvertising{.on = true});
        }
    }
    out.emplace_back(Publish{.status = status()});
}

Bytes Agent::info(const ConnId& conn) const {
    // device_id is validated hex and the state names are fixed ASCII, so
    // plain concatenation produces valid JSON.
    const std::string_view state =
        (session_ && session_->conn != conn) ? std::string_view("busy") : to_string(state_.state);
    return to_bytes(R"({"device_id":")" + id_->device_id + R"(","state":")" + std::string(state) + R"(","v":1})");
}

// ----------------------------------------------------------------- messages

WriteOutcome Agent::on_write(const ConnId& conn, ByteView chunk, std::size_t mtu, Clock now) {
    now_ms_ = now.mono_ms;
    WriteOutcome w;
    if (!session_ || session_->conn != conn) {
        // Not the central in session: ATT error to that client only, then drop it.
        w.accepted = false;
        w.actions.emplace_back(Log{.event = "busy", .detail = "write from a central not in session"});
        w.actions.emplace_back(Disconnect{.conn = conn});
        return w;
    }
    session_->mtu = std::max(mtu, chunk::kMinMtu);
    session_->last_write_ms = now.mono_ms;
    auto msg = session_->rx.push(chunk);
    if (!msg) {
        end_session("chunk framing: " + msg.error().message(), w.actions, true);
        return w;
    }
    const std::optional<Bytes>& complete = *msg;
    if (!complete) {
        return w; // more chunks to come
    }
    handle_events(session_->dev.handle(*complete, attempts_, now.unix_s), now, w.actions);
    return w;
}

bool Agent::send(const Result<Bytes>& msg, Actions& out) {
    if (!session_) {
        return false;
    }
    if (!msg) {
        end_session("cannot build reply: " + msg.error().message(), out, true);
        return false;
    }
    auto chunks = chunk::split(*msg, session_->mtu);
    if (!chunks) {
        end_session("cannot chunk reply: " + chunks.error().message(), out, true);
        return false;
    }
    for (Bytes& c : *chunks) {
        out.emplace_back(Notify{.conn = session_->conn, .chunk = std::move(c)});
    }
    return true;
}

void Agent::handle_events(std::vector<device::DeviceEvent> events, Clock now, Actions& out) {
    for (auto& e : events) {
        if (!session_) {
            return;
        }
        if (const auto* s = std::get_if<device::SendEvent>(&e)) {
            (void)send(s->bytes, out);
        } else if (const auto* c = std::get_if<device::CloseEvent>(&e)) {
            end_session(c->reason, out, true);
            return;
        } else {
            handle_request(std::get<device::RequestEvent>(e).request, now, out);
        }
    }
}

void Agent::handle_request(device::Request& req, Clock now, Actions& out) {
    if (!session_) {
        return;
    }
    Session& s = *session_;
    const bool is_finish = std::holds_alternative<device::FinishRequest>(req);
    if (!is_finish && s.pending != Pending::None) {
        // One request at a time; the configurator may resend (PROTOCOL §7.5).
        (void)send(s.dev.reply_error("bad_request", "another request is in progress"), out);
        return;
    }
    if (std::holds_alternative<device::ScanRequest>(req)) {
        s.pending = Pending::Scan;
        out.emplace_back(RequestScan{});
        return;
    }
    if (std::holds_alternative<device::GetResultRequest>(req)) {
        // PROTOCOL §7.6: the last result, signed for this session.
        if (!last_sent_result_) {
            (void)send(s.dev.reply_error("no_result", "no result since boot or reset"), out);
            return;
        }
        const bool ok = last_sent_result_->ok;
        if (send(s.dev.reply_result(*last_sent_result_), out) && session_) {
            session_->success_sent = ok && pending_.has_value();
            session_->success_uuid = session_->success_sent ? std::optional(pending_->uuid) : std::nullopt;
            session_->success_country = session_->success_sent ? pending_->country : std::nullopt;
        }
        return;
    }
    if (auto* sw = std::get_if<device::SetWifiRequest>(&req)) {
        if (pending_) {
            // A new set_wifi replaces the pending connection (the adapter
            // removes it before joining the new network).
            pending_.reset();
            state_.pending_uuid.reset();
            persist(out);
        }
        s.pending = Pending::Wifi;
        s.wifi_ssid = sw->creds.ssid;
        s.wifi_country = sw->creds.country;
        s.wifi_deadline_ms = now.mono_ms + cfg_.wifi_connect_ms;
        if (!is_supported(sw->creds.security)) {
            // enterprise / WEP: well-formed, but v1 does not join them (802.1X is designed, PROTOCOL §17).
            finish_wifi(failed(FailureReason::UnsupportedSecurity), now, out);
            return;
        }
        if (send(s.dev.reply_status("connecting"), out)) {
            out.emplace_back(ApplyWifi{.creds = std::move(sw->creds)}); // the Secret moves on; no copy kept here
        }
        return;
    }
    // finish: answer bye, then end the session. It commits only if the last
    // result this session sent was a success (PROTOCOL §7.4).
    (void)send(s.dev.reply_bye(), out);
    end_session("finished", out, true, true);
}

// ----------------------------------------------------------------- system answers

Actions Agent::on_scan_result(const Result<std::vector<Network>>& networks, Clock now) {
    now_ms_ = now.mono_ms;
    Actions out;
    if (!session_ || session_->pending != Pending::Scan) {
        return out; // session ended meanwhile
    }
    session_->pending = Pending::None;
    if (!networks) {
        out.emplace_back(Log{.event = "scan_failed", .detail = networks.error().message()});
    }
    (void)send(session_->dev.reply_networks(networks ? listed_networks(*networks) : std::vector<Network>{}), out);
    return out;
}

Actions Agent::on_wifi_result(const WifiOutcome& outcome, Clock now) {
    now_ms_ = now.mono_ms;
    Actions out;
    if (!session_ || session_->pending != Pending::Wifi) {
        out.emplace_back(Log{.event = "result_ignored", .detail = "no request waiting"});
        return out;
    }
    finish_wifi(outcome, now, out);
    return out;
}

void Agent::finish_wifi(const WifiOutcome& outcome, Clock now, Actions& out) {
    if (!session_) {
        return;
    }
    Session& s = *session_;
    s.pending = Pending::None;
    ResultBody body;
    body.ok = outcome.ok;
    body.device_id = id_->device_id;
    body.ssid = s.wifi_ssid;
    if (outcome.ok) {
        body.ip = outcome.ip;
        body.gateway = outcome.gateway;
        body.gateway_reachable = outcome.gateway_reachable;
    } else {
        body.reason = outcome.reason.value_or(FailureReason::DeviceError);
    }
    body.boot_id = boot_id_;
    body.uptime_s = now.mono_ms / 1000;

    // A failed retry after a success replaces it: only the last result counts.
    s.success_sent = false;
    s.success_uuid.reset();
    s.success_country.reset();
    state_.last_result = body;
    last_sent_result_ = body;
    persist(out);
    out.emplace_back(
        Log{.event = "result", .detail = body.ok ? std::string("ok") : std::string(to_string(*body.reason))});
    // Committed only when `finish` acknowledges this signed success (PROTOCOL §7.4).
    if (send(s.dev.reply_result(body), out) && session_) {
        session_->success_sent = body.ok;
        session_->success_uuid = body.ok ? outcome.connection_uuid : std::nullopt;
        session_->success_country = body.ok ? s.wifi_country : std::nullopt;
        out.emplace_back(Publish{.status = status()});
    }
}

Actions Agent::on_connectivity(bool up, Clock now) {
    now_ms_ = now.mono_ms;
    Actions out;
    if (state_.state == LifecycleState::Unprovisioned) {
        return out;
    }
    if (up) {
        down_since_ms_.reset();
        if (state_.state == LifecycleState::Offline) {
            set_state(LifecycleState::Provisioned, out);
            out.emplace_back(Publish{.status = status()});
        }
    } else if (!down_since_ms_) {
        down_since_ms_ = now.mono_ms;
    }
    return out;
}

// ----------------------------------------------------------------- timers

std::optional<std::uint64_t> Agent::next_deadline_ms() const {
    std::optional<std::uint64_t> next;
    const auto consider = [&next](std::uint64_t t) { next = next ? std::min(*next, t) : t; };
    if (session_) {
        if (!session_->dev.is_authenticated()) {
            consider(session_->started_ms + cfg_.handshake_ms);
        }
        consider(session_->last_write_ms + cfg_.idle_ms);
        consider(session_->started_ms + cfg_.session_ms);
        if (session_->pending == Pending::Wifi) {
            consider(session_->wifi_deadline_ms);
        }
    } else if (state_.state == LifecycleState::Unprovisioned) {
        if (pending_) {
            consider(pending_->deadline_ms);
        }
        if (window_open_) {
            consider(window_end_ms());
        }
    }
    if (state_.state == LifecycleState::Provisioned && down_since_ms_) {
        consider(*down_since_ms_ + cfg_.retry_window_ms);
    }
    return next;
}

Actions Agent::on_timer(Clock now) {
    now_ms_ = now.mono_ms;
    Actions out;
    const std::uint64_t t = now.mono_ms;
    if (session_ && session_->pending == Pending::Wifi && t >= session_->wifi_deadline_ms) {
        out.emplace_back(CancelWifi{});
        finish_wifi(failed(FailureReason::Timeout), now, out);
    }
    if (session_) {
        const Session& s = *session_;
        if (!s.dev.is_authenticated() && t >= s.started_ms + cfg_.handshake_ms) {
            end_session("handshake timeout", out, true);
        } else if (t >= s.last_write_ms + cfg_.idle_ms) {
            end_session("idle timeout", out, true);
        } else if (t >= s.started_ms + cfg_.session_ms) {
            end_session("session timeout", out, true);
        }
    }
    if (!session_ && state_.state == LifecycleState::Unprovisioned) {
        // A session running at the deadline is not cut short; end_session
        // repeats these checks when it ends.
        if (pending_ && t >= pending_->deadline_ms) {
            roll_back("no finish within the fail-safe", out);
            out.emplace_back(Publish{.status = status()});
        }
        if (window_open_ && t >= window_end_ms()) {
            close_window(out);
        }
    }
    if (state_.state == LifecycleState::Provisioned && down_since_ms_ && t >= *down_since_ms_ + cfg_.retry_window_ms) {
        set_state(LifecycleState::Offline, out);
        out.emplace_back(Publish{.status = status()});
    }
    return out;
}

} // namespace keymaker::compute
