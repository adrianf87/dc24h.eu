#include "internal.hpp"

namespace dc24h::logging {
using namespace logger_detail;

namespace {
bool security_outcome(ConnectionEvent event) noexcept {
    switch (event) {
    case ConnectionEvent::tls_handshake_failed:
    case ConnectionEvent::handshake_timeout:
    case ConnectionEvent::security_quota:
    case ConnectionEvent::partial_frame_timeout:
    case ConnectionEvent::login_rejected:
    case ConnectionEvent::login_timeout:
    case ConnectionEvent::negotiation_limit:
    case ConnectionEvent::identity_limit:
    case ConnectionEvent::authentication_revoked:
    case ConnectionEvent::authentication_limit:
    case ConnectionEvent::kicked:
    case ConnectionEvent::banned:
        return true;
    default:
        return false;
    }
}

std::string_view event_name(ConnectionEvent event) noexcept {
    switch (event) {
    case ConnectionEvent::accepted: return "accepted";
    case ConnectionEvent::peer_closed: return "peer_closed";
    case ConnectionEvent::tls_ready: return "tls_ready";
    case ConnectionEvent::tls_handshake_failed: return "tls_handshake_failed";
    case ConnectionEvent::tls_closed: return "tls_closed";
    case ConnectionEvent::tls_read_error: return "tls_read_error";
    case ConnectionEvent::tcp_read_error: return "tcp_read_error";
    case ConnectionEvent::adc_parser_allocation: return "adc_parser_allocation";
    case ConnectionEvent::socket_error: return "socket_error";
    case ConnectionEvent::idle_timeout: return "idle_timeout";
    case ConnectionEvent::handshake_timeout: return "handshake_timeout";
    case ConnectionEvent::shutdown: return "shutdown";
    case ConnectionEvent::security_quota: return "security_quota";
    case ConnectionEvent::partial_frame_timeout: return "partial_frame_timeout";
    case ConnectionEvent::login_ready: return "login_ready";
    case ConnectionEvent::login_rejected: return "login_rejected";
    case ConnectionEvent::login_timeout: return "login_timeout";
    case ConnectionEvent::output_timeout: return "output_timeout";
    case ConnectionEvent::output_limit: return "output_limit";
    case ConnectionEvent::write_error: return "write_error";
    case ConnectionEvent::peer_status: return "peer_status";
    case ConnectionEvent::close_timeout: return "close_timeout";
    case ConnectionEvent::negotiation_limit: return "negotiation_limit";
    case ConnectionEvent::authentication_limit: return "authentication_limit";
    case ConnectionEvent::banned: return "banned";
    case ConnectionEvent::pinger_complete: return "pinger_complete";
    case ConnectionEvent::kicked: return "kicked";
    case ConnectionEvent::authentication_revoked: return "authentication_revoked";
    case ConnectionEvent::identity_limit: return "identity_limit";
    }
    return {};
}
} // namespace

std::string_view connection_event_name(ConnectionEvent event) noexcept { return event_name(event); }

bool Logger::allow_event(RateKind kind, std::size_t limit, Clock::time_point now) noexcept {
    auto& budget = budgets_[static_cast<std::size_t>(kind)];
    if (now >= budget.window_end) {
        budget.window_end = now + report_interval;
        budget.emitted = 0;
    }
    if (budget.emitted < limit) {
        ++budget.emitted;
        return true;
    }
    chat::add_saturating(budget.stats.suppressed_total);
    if (text_status_.state == SinkState::unavailable || stopping_) {
        chat::add_saturating(budget.stats.undelivered_total);
        return false;
    }
    if (budget.pending == 0) {
        budget.report_after = std::max(budget.report_after, budget.window_end);
        text_queue_.notify_one();
    }
    chat::add_saturating(budget.pending);
    return false;
}

void Logger::schedule_reports(Clock::time_point now) noexcept {
    constexpr std::string_view messages[]{
        "Connection log events suppressed=", "Suppressed security records=", "Chat log events suppressed=",
    };
    for (std::size_t i = 0; i < budgets_.size(); ++i) {
        if (text_queue_.records.size() >= max_pending_records - reserved_error_records) { return; }
        auto& budget = budgets_[i];
        if (budget.pending == 0 || (!stopping_ && now < budget.report_after)) { continue; }
        try {
            const auto message = std::string(messages[i]) + std::to_string(budget.pending);
            text_queue_.records.push_back({log_line("WARN", message, language_), static_cast<RateKind>(i), budget.pending});
            budget.pending = 0;
            budget.report_after = now + report_interval;
        } catch (...) {
            budget.report_after = now + report_interval;
            if (stopping_) { chat::add_saturating(budget.stats.undelivered_total, std::exchange(budget.pending, 0)); }
        }
    }
}

Logger::Clock::time_point Logger::next_report() const noexcept {
    auto due = Clock::time_point::max();
    for (const auto& budget : budgets_) {
        if (budget.pending != 0) { due = std::min(due, budget.report_after); }
    }
    return due;
}

void Logger::connection(ConnectionEvent event, std::uint64_t id, bool secure) noexcept {
    const auto action = event_name(event);
    if (action.empty()) { return; }
    try {
        const std::lock_guard lock(mutex_);
        const auto now = Clock::now();
        if ((level_ == Level::info || level_ == Level::warning) && security_outcome(event) &&
            allow_event(RateKind::security, 32, now)) {
            write_unlocked(Level::warning, "Security record=" + std::string(action));
        }
        if (connection_enabled() && allow_event(RateKind::connection, 64, now)) {
            write_unlocked(Level::info, "Connection id=" + std::to_string(id) +
                           " transport=" + (secure ? "ADCS" : "ADC") +
                           " event=" + std::string(action));
        }
    } catch (...) { /* Peer logging must not stop the reactor. */ }
}

void Logger::chat_event(chat::Event event) noexcept {
    const auto index = static_cast<std::size_t>(event);
    if (!chat_ || level_ != Level::info || index >= chat::event_names.size()) { return; }
    try {
        const std::lock_guard lock(mutex_);
        if (allow_event(RateKind::chat, 32, Clock::now())) {
            write_unlocked(Level::info, "Chat event=" + std::string(chat::event_names[index]));
        }
    } catch (...) { /* Best effort; accounting and dispatch never depend on I/O. */ }
}

} // namespace dc24h::logging
