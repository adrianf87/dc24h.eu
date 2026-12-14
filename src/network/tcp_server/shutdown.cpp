#include "reactor.hpp"

namespace dc24h::network {
using namespace tcp_detail;

void TcpServer::Reactor::log_stopped() {
    server.logger_.event_json(JsonCategory::hub, "network_stopped", {
        {"accepted", server.accepted_.load()}, {"rejected", server.rejected_.load()}, {"closed", server.closed_.load()},
        {"peak_connections", server.peak_connections_.load()}, {"received_bytes", server.received_bytes_.load()}, {"sent_bytes", server.sent_bytes_.load()},
        {"adc_frames", server.adc_frames_.load()}, {"unknown_commands", server.adc_unknown_.load()}, {"invalid_frames", server.adc_invalid_.load()},
        {"keepalives", server.adc_keepalives_.load()}, {"tls_handshakes", server.adcs_handshakes_.load()}, {"tls_incomplete", server.adcs_incomplete_.load()},
        {"tls_handshake_rejected", tls_handshake_rejections},
        {"tls_protocol_errors", tls_errors[static_cast<std::size_t>(adcs::IoError::protocol)]},
        {"tls_transport_errors", tls_errors[static_cast<std::size_t>(adcs::IoError::transport)]},
        {"tls_unexpected_eof", tls_errors[static_cast<std::size_t>(adcs::IoError::unexpected_eof)]},
        {"tls_internal_errors", tls_errors[static_cast<std::size_t>(adcs::IoError::internal)]},
        {"tls_unacknowledged_shutdowns", tls_unacknowledged_shutdowns},
        {"security_rejected", server.security_rejected_.load()}, {"security_closed", server.security_closed_.load()},
        {"tracked_ips", server.tracked_ips_.load()}, {"tracked_ipv6_64", server.tracked_ipv6_64_.load()},
        {"tracked_ipv6_48", server.tracked_ipv6_48_.load()}, {"history_rejected", server.history_rejected_.load()},
        {"accept_rate_pauses", server.accept_rate_pauses_.load()}, {"tls_rate_rejected", server.tls_rate_rejected_.load()},
        {"input_rate_closed", server.input_rate_closed_.load()}, {"parser_work_closed", server.parser_work_closed_.load()},
        {"successful_logins", server.successful_logins_.load()}, {"peak_online_users", server.peak_online_users_.load()},
        {"accept_pauses", server.accept_pauses_.load()},
    });
    server.logger_.info("Users stopped; online=" + std::to_string(server.online_users_.load()) +
                 " peak_online=" + std::to_string(server.peak_online_users_.load()) +
                 " successful_logins=" + std::to_string(server.successful_logins_.load()));
    server.logger_.info("Network stopped; all TCP sockets closed; accepted=" + std::to_string(server.accepted_.load()) +
                 " rejected=" + std::to_string(server.rejected_.load()) +
                 " received_bytes=" + std::to_string(server.received_bytes_.load()) +
                 " sent_bytes=" + std::to_string(server.sent_bytes_.load()) +
                 " closed=" + std::to_string(server.closed_.load()) +
                 " peak_connections=" + std::to_string(server.peak_connections_.load()));
    server.logger_.info("Security stopped; rejected=" + std::to_string(server.security_rejected_.load()) +
                 " closed=" + std::to_string(server.security_closed_.load()));
    server.logger_.info("ADC stopped; frames=" + std::to_string(server.adc_frames_.load()) +
                 " unknown_commands=" + std::to_string(server.adc_unknown_.load()) +
                 " invalid_frames=" + std::to_string(server.adc_invalid_.load()) +
                 " keepalives=" + std::to_string(server.adc_keepalives_.load()));
    if (std::atomic_load(&server.tls_context_)) {
        server.logger_.info("ADCS stopped; handshakes=" + std::to_string(server.adcs_handshakes_.load()) +
                     " incomplete=" + std::to_string(server.adcs_incomplete_.load()));
    }
}

} // namespace dc24h::network
