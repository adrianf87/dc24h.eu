#include "reactor.hpp"
#include "../connection_diagnostics.hpp"

namespace dc24h::network::tcp_detail {

void log_adc_input(logging::Logger& logger, std::string_view event, std::uint64_t id, const Connection& connection,
                   std::size_t bytes, std::string_view reason) noexcept {
    network::log_adc_input(logger, event, id, static_cast<bool>(connection.tls), bytes, reason);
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
        logging::ConnectionDetails d{};
        d.id = id;
        d.secure = static_cast<bool>(connection.tls);
        d.peer_ip = std::string_view(connection.peer_key).substr(2);
        d.peer_port = connection.peer_port;
        d.local_endpoint = connection.local_endpoint;
        d.account_id = connection.account_id;
        add_session_diagnostics(d, login, id, transport_cause);
        d.tls_ready = d.secure && connection.tls_ready;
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
        d.received_bytes = connection.received; d.sent_bytes = connection.sent;
        d.invalid_frames = connection.invalid_frames;
        d.received_frames = connection.received_frames;
        d.sent_frames = connection.sent_frames;
        d.keepalives = connection.keepalives;
        server.logger_.connection_json(event, d);
    } catch (...) { /* Best effort; never interfere with disconnect. */ }
}

} // namespace dc24h::network
