#include "reactor.hpp"

namespace dc24h::network::tcp_detail {

constexpr std::array close_events{
    std::pair{Cause::protocol_rejected,Event::login_rejected},
    std::pair{Cause::peer_status,Event::peer_status}, std::pair{Cause::peer_closed,Event::peer_closed},
    std::pair{Cause::tls_handshake_failed,Event::tls_handshake_failed}, std::pair{Cause::tls_closed,Event::tls_closed},
    std::pair{Cause::tls_read_error,Event::tls_read_error}, std::pair{Cause::tcp_read_error,Event::tcp_read_error},
    std::pair{Cause::socket_error,Event::socket_error}, std::pair{Cause::write_error,Event::write_error},
    std::pair{Cause::shutdown,Event::shutdown}, std::pair{Cause::login_timeout,Event::login_timeout},
    std::pair{Cause::idle_timeout,Event::idle_timeout}, std::pair{Cause::handshake_timeout,Event::handshake_timeout},
    std::pair{Cause::partial_frame_timeout,Event::partial_frame_timeout}, std::pair{Cause::output_timeout,Event::output_timeout},
    std::pair{Cause::output_limit,Event::output_limit}, std::pair{Cause::security_quota,Event::security_quota},
    std::pair{Cause::negotiation_limit,Event::negotiation_limit}, std::pair{Cause::identity_limit,Event::identity_limit},
    std::pair{Cause::authentication_revoked,Event::authentication_revoked},
    std::pair{Cause::kicked,Event::kicked},
    std::pair{Cause::banned,Event::banned},
    std::pair{Cause::pinger_complete,Event::pinger_complete},
    std::pair{Cause::authentication_limit,Event::authentication_limit},
    std::pair{Cause::close_timeout,Event::close_timeout}, std::pair{Cause::internal_error,Event::socket_error}
};
Cause session_cause(Event event) noexcept {
    if (event == Event::adc_parser_allocation) { return Cause::internal_error; }
    for (const auto& [cause,value] : close_events) { if (value==event) { return cause; } }
    return Cause::internal_error;
}
Event session_event(std::optional<Cause> cause) noexcept {
    for (const auto& [value,event] : close_events) { if (cause==value) { return event; } }
    return Event::login_rejected;
}

void log_adc_input(logging::Logger& logger, std::string_view event, std::uint64_t id, const Connection& connection,
                   std::size_t bytes, std::string_view reason) noexcept {
    logger.event_json(JsonCategory::adc, event, {
        {"connection_id", id}, {"transport", connection.tls ? "ADCS" : "ADC"},
        {"frame_bytes", bytes}, {"reason", reason},
    });
}

} // namespace dc24h::network::tcp_detail

namespace dc24h::network {
using namespace tcp_detail;

void TcpServer::Reactor::warn_once(Warning category, std::string_view message) {
    const auto now = Clock::now();
    auto& last = last_warnings[static_cast<std::size_t>(category)];
    if (!last || now - *last >= std::chrono::seconds(5)) {
        last = now;
        server.logger_.warning(message);
    }
}

void TcpServer::Reactor::note_tls_error(Connection& connection, const adcs::IoResult& result) {
    connection.tls_error = result.ssl_error;
    connection.openssl_error = result.openssl_error;
    connection.tls_error_kind = result.kind;
    if (result.system_error) { connection.socket_error = result.system_error; }
    if (result.kind != adcs::IoError::none) { ++tls_errors[static_cast<std::size_t>(result.kind)]; }
}

void TcpServer::Reactor::log_peer(std::string_view event, std::uint64_t id, const Connection& connection,
                                  std::optional<Cause> transport_cause) noexcept {
    if (!server.logger_.connection_json_enabled()) { return; }
    try {
        const auto& session = login.session_model(id);
        const auto diagnostic = login.connection_diagnostic(id);
        logging::ConnectionDetails d{};
        d.id = id;
        d.secure = static_cast<bool>(connection.tls);
        d.peer_ip = std::string_view(connection.peer_key).substr(2);
        d.peer_port = connection.peer_port;
        d.local_endpoint = connection.local_endpoint;
        d.sid = diagnostic.sid; d.nickname = diagnostic.nickname; d.role = diagnostic.role;
        d.client = diagnostic.client; d.client_version = diagnostic.client_version;
        d.adc_status = diagnostic.status;
        d.account_id = connection.account_id;
        const auto session_reason = session.terminal_cause();
        if (const auto cause = session_reason ? session_reason : transport_cause) {
            if (*cause == Cause::protocol_rejected) { d.terminal_cause = "protocol_rejected"; }
            else if (*cause == Cause::internal_error) { d.terminal_cause = "internal_error"; }
            else { d.terminal_cause = logging::connection_event_name(session_event(cause)); }
        }
        switch (login.state(id)) {
        case adc::ConnectionState::protocol: d.adc_state = "protocol"; break;
        case adc::ConnectionState::identify: d.adc_state = "identify"; break;
        case adc::ConnectionState::verify: d.adc_state = "verify"; break;
        case adc::ConnectionState::synchronizing: d.adc_state = "synchronizing"; break;
        case adc::ConnectionState::normal: d.adc_state = "normal"; break;
        case adc::ConnectionState::closing: d.adc_state = "closing"; break;
        case adc::ConnectionState::disconnected: d.adc_state = "disconnected"; break;
        }
        d.tls_ready = d.secure && connection.tls_ready;
        d.login_ready = session.was_ready();
        d.tls_close_notify_sent = connection.tls_close_sent_at.has_value();
        d.tls_close_notify_received = connection.tls_close_notify_received;
        if (connection.tls) {
            d.tls_state = connection.tls->handshake_state();
            d.tls_version = connection.tls->negotiated_version();
            d.tls_cipher = connection.tls->negotiated_cipher();
            d.transport_received_bytes = connection.tls->transport_received();
            d.transport_sent_bytes = connection.tls->transport_sent();
            if (transport_cause == Cause::handshake_timeout) {
                d.tls_timeout_stage = d.transport_received_bytes == 0 ? "no_tls_bytes_read" : "handshake_incomplete";
            }
        } else {
            d.transport_received_bytes = connection.received;
            d.transport_sent_bytes = connection.sent;
        }
        d.tls_handshake_calls = connection.handshake_calls;
        d.tls_error = connection.tls_error; d.tls_reason = connection.openssl_error;
        d.tls_error_kind = adcs::error_name(connection.tls_error_kind);
        d.socket_error = connection.socket_error;
        d.duration_ms = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
            Clock::now() - session.timeline().accepted).count());
        d.received_bytes = connection.received; d.sent_bytes = connection.sent;
        d.invalid_frames = connection.invalid_frames;
        d.received_frames = connection.received_frames;
        d.sent_frames = connection.sent_frames;
        d.keepalives = connection.keepalives;
        server.logger_.connection_json(event, d);
    } catch (...) { /* Best effort; never interfere with disconnect. */ }
}

} // namespace dc24h::network
