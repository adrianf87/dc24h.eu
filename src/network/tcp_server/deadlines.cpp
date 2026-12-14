#include "reactor.hpp"

namespace dc24h::network {
using namespace tcp_detail;

ClientDeadlines TcpServer::Reactor::client_deadlines(const users::Session& session, const Connection& connection) {
    ClientDeadlines times;
    if (session.closing()) {
        times.terminal = *session.timeline().closing + server.options_.security.close_timeout;
        if (connection.tls_close_sent_at && drain_deadline) {
            const auto grace_start = std::max(*connection.tls_close_sent_at, *drain_deadline - drain_budget);
            times.terminal = std::min(times.terminal, grace_start + shutdown_alert_grace);
        }
        return times;
    }
    const auto accepted = session.timeline().accepted;
    if (connection.tcp_eof) { times.terminal = *connection.tcp_eof + server.options_.security.close_timeout; }
    if (connection.tls && !connection.tls_ready) { times.handshake = accepted + server.options_.security.tls_handshake_timeout; }
    times.partial = connection.frame_deadline.next();
    if (!session.was_ready()) { times.login = accepted + server.options_.security.login_timeout; }
    if (connection.output_progress) { times.output = *connection.output_progress + server.options_.security.output_timeout; }
    const auto idle = active_settings->idle_timeout.count() == 0 && !session.was_ready()
        ? default_idle_timeout : active_settings->idle_timeout;
    if (idle.count() != 0) { times.idle = connection.last_activity + idle; }
    return times;
}

bool TcpServer::Reactor::expire(Iterator iterator, Clock::time_point now) {
    auto& connection = iterator->second;
    const auto times = client_deadlines(login.session_model(iterator->first), connection);
    if (now >= times.terminal) {
        // The terminal ADC output and local alert were already delivered.
        // Retain the session's terminal event when only the peer alert is missing.
        const auto reason = connection.tls_close_sent_at
            ? session_event(login.session_model(iterator->first).terminal_cause()) : Event::close_timeout;
        disconnect(iterator, reason);
        return true;
    }
    const bool handshake = connection.tls && !connection.tls_ready;
    const bool handshake_expired = now >= times.handshake;
    const bool partial_expired = now >= times.partial;
    const bool idle_expired = now >= times.idle;
    const bool login_expired = now >= times.login;
    const bool output_expired = now >= times.output;
    if (!handshake_expired && !partial_expired && !idle_expired && !login_expired && !output_expired) { return false; }
    if (handshake_expired || (handshake && (idle_expired || login_expired))) {
        count_security_close(connection);
        warn_once(Warning::handshake_timeout, "ADCS handshake timed out; connection closed");
        disconnect(iterator, Event::handshake_timeout);
    } else if (partial_expired) {
        count_security_close(connection);
        warn_once(Warning::partial_frame, "Security partial frame timed out; connection closed");
        begin_close(iterator, adc::CloseReason::partial_frame_timeout, now);
        return false;
    } else if (login_expired || output_expired) {
        count_security_close(connection);
        warn_once(login_expired ? Warning::login_timeout : Warning::output_timeout,
                  login_expired ? "ADC login timed out; connection closed" : "ADC output stalled; connection closed");
        if (output_expired) { disconnect(iterator, Event::output_timeout); }
        else {
            begin_close(iterator, adc::CloseReason::login_timeout, now);
            return false;
        }
    } else {
        warn_once(Warning::idle, "Network idle connection closed");
        begin_close(iterator, adc::CloseReason::idle_timeout, now);
        return false;
    }
    return true;
}

} // namespace dc24h::network
