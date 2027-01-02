#pragma once

#include "dc24h/adc/login.hpp"
#include "dc24h/logging/logger.hpp"

namespace dc24h::network {

inline void log_listener_ready(logging::Logger& logger, std::string_view address, bool secure) {
    logger.info(std::string(secure ? "ADCS" : "Network") + " listening on " + std::string(address));
    logger.event_json(logging::JsonCategory::hub, "listener_ready", {
        {"local_endpoint", address}, {"transport", secure ? "ADCS" : "ADC"},
    });
}

inline void log_listener_failure(logging::Logger& logger, std::string_view address, bool secure,
                                 std::string_view operation, int error) noexcept {
    logger.event_json(logging::JsonCategory::hub, "listener_failed", {
        {"local_endpoint", address}, {"transport", secure ? "ADCS" : "ADC"},
        {"operation", operation}, {"socket_error", static_cast<unsigned>(error)},
    });
}

inline logging::ConnectionEvent connection_event(users::CloseCause cause) noexcept {
    using Cause = users::CloseCause;
    using Event = logging::ConnectionEvent;
    switch (cause) {
    case Cause::protocol_rejected: return Event::login_rejected;
    case Cause::peer_status: return Event::peer_status;
    case Cause::peer_closed: return Event::peer_closed;
    case Cause::tls_handshake_failed: return Event::tls_handshake_failed;
    case Cause::tls_closed: return Event::tls_closed;
    case Cause::tls_read_error: return Event::tls_read_error;
    case Cause::tcp_read_error: return Event::tcp_read_error;
    case Cause::socket_error:
    case Cause::internal_error: return Event::socket_error;
    case Cause::write_error: return Event::write_error;
    case Cause::shutdown: return Event::shutdown;
    case Cause::login_timeout: return Event::login_timeout;
    case Cause::idle_timeout: return Event::idle_timeout;
    case Cause::handshake_timeout: return Event::handshake_timeout;
    case Cause::partial_frame_timeout: return Event::partial_frame_timeout;
    case Cause::output_timeout: return Event::output_timeout;
    case Cause::output_limit: return Event::output_limit;
    case Cause::security_quota: return Event::security_quota;
    case Cause::negotiation_limit: return Event::negotiation_limit;
    case Cause::identity_limit: return Event::identity_limit;
    case Cause::authentication_revoked: return Event::authentication_revoked;
    case Cause::kicked: return Event::kicked;
    case Cause::banned: return Event::banned;
    case Cause::pinger_complete: return Event::pinger_complete;
    case Cause::authentication_limit: return Event::authentication_limit;
    case Cause::close_timeout: return Event::close_timeout;
    }
    return Event::login_rejected;
}

inline void add_session_diagnostics(logging::ConnectionDetails& details, const adc::LoginHub& hub,
                                    adc::LoginHub::Id id, std::optional<users::CloseCause> transport_cause) {
    using Cause = users::CloseCause;
    const auto& session = hub.session_model(id);
    const auto diagnostic = hub.connection_diagnostic(id);
    details.sid = diagnostic.sid;
    details.nickname = diagnostic.nickname;
    details.role = diagnostic.role;
    details.client = diagnostic.client;
    details.client_version = diagnostic.client_version;
    details.adc_status = diagnostic.status;
    details.login_ready = session.was_ready();
    const auto session_cause = session.terminal_cause();
    if (const auto cause = session_cause ? session_cause : transport_cause) {
        if (*cause == Cause::protocol_rejected) { details.terminal_cause = "protocol_rejected"; }
        else if (*cause == Cause::internal_error) { details.terminal_cause = "internal_error"; }
        else { details.terminal_cause = logging::connection_event_name(connection_event(*cause)); }
    }
    switch (hub.state(id)) {
    case adc::ConnectionState::protocol: details.adc_state = "protocol"; break;
    case adc::ConnectionState::identify: details.adc_state = "identify"; break;
    case adc::ConnectionState::verify: details.adc_state = "verify"; break;
    case adc::ConnectionState::synchronizing: details.adc_state = "synchronizing"; break;
    case adc::ConnectionState::normal: details.adc_state = "normal"; break;
    case adc::ConnectionState::closing: details.adc_state = "closing"; break;
    case adc::ConnectionState::disconnected: details.adc_state = "disconnected"; break;
    }
    details.duration_ms = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
        security::Clock::now() - session.timeline().accepted).count());
}

inline void log_adc_input(logging::Logger& logger, std::string_view event, std::uint64_t id, bool secure,
                          std::size_t bytes, std::string_view reason = {}) noexcept {
    logger.event_json(logging::JsonCategory::adc, event, {
        {"connection_id", id}, {"transport", secure ? "ADCS" : "ADC"},
        {"frame_bytes", bytes}, {"reason", reason},
    });
}

} // namespace dc24h::network
