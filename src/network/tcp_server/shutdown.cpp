#include "reactor.hpp"

namespace dc24h::network {
using namespace tcp_detail;

void TcpServer::Reactor::log_stopped() {
    const auto& transport = totals.transport_security;
    server.logger_.event_json(JsonCategory::hub, "network_stopped", {
        {"accepted", totals.accepted}, {"rejected", totals.rejected}, {"closed", totals.closed},
        {"peak_connections", totals.peak_connections}, {"received_bytes", totals.received_bytes}, {"sent_bytes", totals.sent_bytes},
        {"adc_frames", totals.adc_frames}, {"unknown_commands", totals.adc_unknown}, {"invalid_frames", totals.adc_invalid},
        {"keepalives", totals.adc_keepalives}, {"tls_handshakes", totals.adcs_handshakes}, {"tls_incomplete", totals.adcs_incomplete},
        {"tls_handshake_rejected", tls_handshake_rejections},
        {"tls_protocol_errors", tls_errors[static_cast<std::size_t>(adcs::IoError::protocol)]},
        {"tls_transport_errors", tls_errors[static_cast<std::size_t>(adcs::IoError::transport)]},
        {"tls_unexpected_eof", tls_errors[static_cast<std::size_t>(adcs::IoError::unexpected_eof)]},
        {"tls_internal_errors", tls_errors[static_cast<std::size_t>(adcs::IoError::internal)]},
        {"tls_unacknowledged_shutdowns", tls_unacknowledged_shutdowns},
        {"security_rejected", totals.security_rejected}, {"security_closed", totals.security_closed},
        {"tracked_ips", transport.tracked_ips}, {"tracked_ipv6_64", transport.tracked_ipv6_64},
        {"tracked_ipv6_48", transport.tracked_ipv6_48}, {"history_rejected", transport.history_rejected},
        {"accept_rate_pauses", transport.accept_rate_pauses}, {"tls_rate_rejected", transport.tls_rate_rejected},
        {"input_rate_closed", transport.input_rate_closed}, {"parser_work_closed", transport.parser_work_closed},
        {"successful_logins", totals.successful_logins}, {"peak_online_users", totals.peak_online_users},
        {"accept_pauses", totals.accept_pauses},
    });
    server.logger_.info("Users stopped; online=" + std::to_string(totals.online_users) +
                 " peak_online=" + std::to_string(totals.peak_online_users) +
                 " successful_logins=" + std::to_string(totals.successful_logins));
    server.logger_.info("Network stopped; all TCP sockets closed; accepted=" + std::to_string(totals.accepted) +
                 " rejected=" + std::to_string(totals.rejected) +
                 " received_bytes=" + std::to_string(totals.received_bytes) +
                 " sent_bytes=" + std::to_string(totals.sent_bytes) +
                 " closed=" + std::to_string(totals.closed) +
                 " peak_connections=" + std::to_string(totals.peak_connections));
    server.logger_.info("Security stopped; rejected=" + std::to_string(totals.security_rejected) +
                 " closed=" + std::to_string(totals.security_closed));
    server.logger_.info("ADC stopped; frames=" + std::to_string(totals.adc_frames) +
                 " unknown_commands=" + std::to_string(totals.adc_unknown) +
                 " invalid_frames=" + std::to_string(totals.adc_invalid) +
                 " keepalives=" + std::to_string(totals.adc_keepalives));
    if (std::atomic_load(&server.tls_context_)) {
        server.logger_.info("ADCS stopped; handshakes=" + std::to_string(totals.adcs_handshakes) +
                     " incomplete=" + std::to_string(totals.adcs_incomplete));
    }
}

} // namespace dc24h::network
