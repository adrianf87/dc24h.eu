#include "output.hpp"

namespace dc24h::adc {
using namespace login_detail;
using admin::HubCommand;
using logging::JsonCategory;

void LoginHub::receive_connection(Id id, const Message& message, users::TimePoint now, transfers::Attempt& attempt) {
    auto& peer = *peers_.at(id);
    try {
        const auto command = std::string(1, static_cast<char>(message.type)) + (message.kind == Command::ctm ? "CTM" : "RCM");
        const auto limited = [&] {
            if (peer.transfer_guard.notice(now)) {
                (void)enqueue(peer, localized_status(*StatusCode::parse("100"), "Connection request rate limit exceeded", command));
            }
        };
        const auto bytes = message_bytes(message);
        // Session/state/source checks still run before admission.
        // Charge every valid request attempt before routing/policy diagnostics.
        if (!peer.transfer_guard.admit(transfers::Direction::outgoing, bytes, now)) {
            attempt.outcome(transfers::Outcome::rate_limited); limited(); return;
        }
        const auto refuse = [&](ConnectionRoutingError error) {
            const auto failure = connection_failure(error, message.kind);
            if (failure.action == FailureAction::reply) {
                (void)enqueue(peer, localized_status(*StatusCode::parse(failure.code), failure.description, command));
            } else if (failure.action == FailureAction::terminate) {
                reject(peer, failure.code, command, failure.description);
            } else {
                attempt.outcome(transfers::Outcome::error);
                check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::internal_error,users::Clock::now()));
            }
        };
        auto prepared = connection_router_.prepare(peer.lifecycle.id(), message);
        if (const auto* error = std::get_if<ConnectionRoutingError>(&prepared)) { refuse(*error); return; }
        const auto& routed = std::get<RoutedConnection>(prepared);
        const auto target = peers_.find(routed.plan().target().value());
        if (target == peers_.end()) { (void)connection_router_.cancel(routed); refuse(ConnectionRoutingError::recipient_unavailable); return; }
        // All senders share this target lifetime's incoming budget. An E echo
        // is part of the same attempt, never an additional incoming request.
        if (!target->second->transfer_guard.admit(transfers::Direction::incoming, bytes, now)) {
            attempt.outcome(transfers::Outcome::recipient_limited);
            (void)connection_router_.cancel(routed); limited(); return;
        }
        const auto result = connection_router_.dispatch(routed, [&](users::SessionId recipient, const SharedConnectionFrame& frame) {
            const auto found = peers_.find(recipient.value());
            if (found == peers_.end()) { return false; }
            try { return enqueue_shared(*found->second, frame); }
            catch (const std::bad_alloc&) {
                attempt.queue_error();
                check_model(sessions_.force_close(recipient,users::CloseCause::internal_error,users::Clock::now())); return false;
            }
        });
        if (const auto* error = std::get_if<ConnectionRoutingError>(&result)) { refuse(*error); }
        else {
            const auto& report = std::get<ConnectionDispatchReport>(result);
            attempt.outcome(transfers::Outcome::routed);
            attempt.delivery(report.queued, report.refused, report.canceled);
        }
    } catch (const std::bad_alloc&) {
        attempt.outcome(transfers::Outcome::error);
        check_model(sessions_.force_close(peer.lifecycle.id(),users::CloseCause::internal_error,users::Clock::now()));
    }
}
std::optional<transfers::Permissions> LoginHub::connection_permissions(users::SessionId id) const noexcept {
    const auto found = peers_.find(id.value());
    if (found == peers_.end() || !found->second->lifecycle.ready()) { return {}; }
    return found->second->transfer_permissions;
}
bool LoginHub::set_transfer_permissions(Id id, transfers::Permissions permissions) noexcept {
    const auto found = peers_.find(id);
    if (found == peers_.end() || !found->second->lifecycle.ready()) { return false; }
    found->second->transfer_permissions = permissions;
    return true;
}

} // namespace dc24h::adc
