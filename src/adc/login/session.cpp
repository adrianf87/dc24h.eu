#include "output.hpp"

namespace dc24h::adc {
using namespace login_detail;
using admin::HubCommand;
using logging::JsonCategory;

namespace {
users::CloseCause session_cause(CloseReason reason) noexcept {
    switch (reason) {
    case CloseReason::login_timeout: return users::CloseCause::login_timeout;
    case CloseReason::idle_timeout: return users::CloseCause::idle_timeout;
    case CloseReason::partial_frame_timeout: return users::CloseCause::partial_frame_timeout;
    case CloseReason::security_quota: return users::CloseCause::security_quota;
    case CloseReason::negotiation_limit: return users::CloseCause::negotiation_limit;
    case CloseReason::identity_limit: return users::CloseCause::identity_limit;
    case CloseReason::tls_closed: return users::CloseCause::tls_closed;
    case CloseReason::shutdown: return users::CloseCause::shutdown;
    }
    return users::CloseCause::internal_error;
}
} // namespace

void LoginHub::connect(Id id, std::string_view address, users::Transport transport, users::TimePoint accepted) {
    const auto key = users::SessionId::from_value(id);
    if (!key) { throw std::logic_error("Zero login connection ID"); }
    const auto registered = sessions_.add(*key, transport, accepted, [&](const users::Session& model) {
        auto peer = std::make_unique<Peer>(pool_, address, model, limits_.anti_flood, limits_.search, limits_.transfers,
            limits_.hublist && limits_.hublist->pings());
        if (!peers_.try_emplace(model.id().value(), std::move(peer)).second) { throw std::logic_error("Duplicate protocol peer"); }
    });
    if (!std::holds_alternative<const users::Session*>(registered)) {
        throw std::logic_error("Duplicate, reused or excess login connection");
    }
    if (transport == users::Transport::adc) { check_model(sessions_.start_negotiation(*key, accepted)); }
}
void LoginHub::transport_ready(Id id, users::TimePoint now, std::string_view tls_version) {
    auto& peer = *peers_.at(id);
    peer.tls_version = tls_version;
    check_model(sessions_.start_negotiation(peer.lifecycle.id(), now));
}

void LoginHub::close(Id id, CloseReason reason, users::TimePoint now) {
    auto& peer = *peers_.at(id);
    if (peer.lifecycle.phase() == users::Phase::accepted) {
        // An unready TLS transport cannot carry an application notice.
        check_model(sessions_.force_close(peer.lifecycle.id(),session_cause(reason),now));
        return;
    }
    try {
        switch (reason) {
        case CloseReason::login_timeout: reject(peer, "240", {}, "Login timed out", users::CloseCause::login_timeout, now); break;
        case CloseReason::idle_timeout: reject(peer, "230", {}, "Idle connection timed out", users::CloseCause::idle_timeout, now); break;
        case CloseReason::partial_frame_timeout: reject(peer, "240", {}, "Incomplete frame timed out", users::CloseCause::partial_frame_timeout, now); break;
        case CloseReason::security_quota: reject(peer, "240", {}, "Protocol resource limit exceeded", users::CloseCause::security_quota, now); break;
        case CloseReason::negotiation_limit: reject(peer, "240", {}, "Negotiation resource limit exceeded", users::CloseCause::negotiation_limit, now); break;
        case CloseReason::identity_limit: reject(peer, "240", {}, "Identity verification rate limit exceeded", users::CloseCause::identity_limit, now); break;
        case CloseReason::shutdown:
            peer.authentication.cancel();
            if (peer.welcome_notices && !peer.lifecycle.was_ready()) { discard_output(peer, true); }
            check_model(sessions_.begin_close(peer.lifecycle.id(), users::CloseCause::shutdown, now));
            break;
        case CloseReason::tls_closed:
            check_model(sessions_.begin_close(peer.lifecycle.id(), users::CloseCause::tls_closed, now));
            peer.authentication.cancel();
            discard_output(peer, false);
            break;
        }
    } catch (const std::bad_alloc&) {
        check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::internal_error,now));
    }
}

void LoginHub::disconnect(Id id, bool announce, users::CloseCause cause, users::TimePoint now) {
    const auto found = peers_.find(id);
    if (found == peers_.end()) { return; }
    auto& peer = *found->second;
    const auto result = user_disconnect_.begin(peer.lifecycle.id(),cause,now);
    const auto* departure = std::get_if<Departure>(&result);
    if (!departure) { throw std::logic_error("User disconnect lifecycle rejected"); }
    (void)search_.forget_searches(peer.lifecycle.id());
    const auto recipient_cutoff = peer.departure_cutoff.value_or(last_publication_);
    // Reclaim all source resources before any allocating public notification.
    // This also releases global queue capacity for the surviving peers' QUI.
    discard_output(peer, false);
    peer.session.disconnect();
    peers_.erase(found); // Drop protocol/output references before deleting the model.
    if (user_disconnect_.release(departure->id, now)) { throw std::logic_error("User disconnect cleanup failed"); }
    if (announce && departure->first) { announce_departure(*departure, recipient_cutoff); }
}
void LoginHub::announce_departure(const Departure& departure, std::uint64_t recipient_cutoff) {
    if (!departure.public_sid && !departure.invalid_public_sid) { return; }
    const auto notify = [recipient_cutoff](const auto& entry) {
        const auto& peer = *entry.second;
        return public_member(peer.lifecycle) && peer.publication <= recipient_cutoff;
    };
    auto recipient = std::ranges::find_if(peers_, notify);
    if (recipient == peers_.end()) { return; }

    std::shared_ptr<const PreparedFrame> notice;
    if (departure.public_sid) {
        try {
            auto message = make_quit(*departure.public_sid);
            auto encoded = serialize(message);
            if (auto* wire = std::get_if<std::string>(&encoded)) {
                notice = std::make_shared<const PreparedFrame>(PreparedFrame{std::move(message), std::move(*wire)});
            }
        } catch (const std::bad_alloc&) {
            // Close affected peers below without attempting another allocation.
        }
    }
    for (; recipient != peers_.end(); ++recipient) {
        if (!notify(*recipient)) { continue; }
        auto& peer = *recipient->second;
        try {
            // Charge the full wire length per peer. Under pressure, close the
            // affected recipient without scanning or evicting other queues.
            if (notice && enqueue_frame(peer, {notice, Completion::observe}, OutputPolicy::required)) { continue; }
        } catch (const std::bad_alloc&) {
            // An isolated queue failure leaves the shared notice usable.
        }
        if (public_member(peer.lifecycle)) { force_close_for_output(peer, users::CloseCause::internal_error); }
    }
}
bool LoginHub::closing(Id id) const { return session_model(id).closing(); }
bool LoginHub::must_close(Id id) const {
    const auto& peer = *peers_.at(id);
    return peer.lifecycle.immediate() || (peer.lifecycle.closing() && peer.output.empty());
}
bool LoginHub::ready(Id id) const { return session_model(id).ready(); }
bool LoginHub::overloaded(Id id) const { return session_model(id).terminal_cause() == users::CloseCause::output_limit; }
bool LoginHub::peer_fatal(Id id) const { return session_model(id).terminal_cause() == users::CloseCause::peer_status; }
const users::Session& LoginHub::session_model(Id id) const {
    const auto key=users::SessionId::from_value(id);
    const auto* model=key ? sessions_.find(*key) : nullptr;
    if (!model) { throw std::out_of_range("Missing session"); }
    return *model;
}
std::optional<users::Snapshot> LoginHub::snapshot(Id id) const {
    const auto key=users::SessionId::from_value(id);
    return key ? sessions_.snapshot(*key) : std::nullopt;
}

ConnectionState LoginHub::state(Id id) const { return peers_.at(id)->session.state(); }


} // namespace dc24h::adc
