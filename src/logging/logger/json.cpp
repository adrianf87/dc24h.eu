#include "json_record.hpp"

namespace dc24h::logging::logger_detail {

// JSON strings are sanitized to valid UTF-8 before JSON escaping. No raw ADC frames.
std::string json_string(std::string_view value) {
    std::string result = "\"";
    for (const char c : sanitize(value, false)) {
        if (c == '"' || c == '\\') { result += '\\'; }
        result += c;
    }
    result += '"';
    return result;
}

} // namespace dc24h::logging::logger_detail

namespace dc24h::logging {
using namespace logger_detail;

namespace {
void connection_fields(JsonRecord& record, const ConnectionDetails& d) {
    record.number("connection_id", d.id);
    record.text("transport", d.secure ? "ADCS" : "ADC");
    record.text("peer_ip", d.peer_ip); record.number("peer_port", d.peer_port);
    record.text("local_endpoint", d.local_endpoint);
    record.text("sid", d.sid); record.text("nickname", d.nickname); record.text("role", d.role);
    record.number("account_id", d.account_id);
    record.text("client", d.client); record.text("client_version", d.client_version);
    record.number("adc_status", d.adc_status);
    record.flag("tls_ready", d.tls_ready); record.flag("login_ready", d.login_ready);
    record.flag("tls_close_notify_sent", d.tls_close_notify_sent);
    record.flag("tls_close_notify_received", d.tls_close_notify_received);
    record.text("tls_state", d.tls_state); record.text("tls_version", d.tls_version); record.text("tls_cipher", d.tls_cipher);
    record.text("tls_timeout_stage", d.tls_timeout_stage);
    record.number("tls_error", d.tls_error); record.number("openssl_error", d.tls_reason);
    record.text("tls_error_kind", d.tls_error_kind);
    record.number("socket_error", d.socket_error);
    record.number("duration_ms", d.duration_ms); record.number("received_bytes", d.received_bytes);
    record.number("sent_bytes", d.sent_bytes); record.number("invalid_frames", d.invalid_frames);
    record.number("received_frames", d.received_frames); record.number("sent_frames", d.sent_frames);
    record.number("keepalives", d.keepalives);
    record.number("transport_received_bytes", d.transport_received_bytes);
    record.number("transport_sent_bytes", d.transport_sent_bytes);
    record.number("tls_handshake_calls", d.tls_handshake_calls);
    record.text("adc_state", d.adc_state);
    record.text("terminal_cause", d.terminal_cause);
}

std::string_view category_name(JsonCategory category) noexcept {
    switch (category) {
    case JsonCategory::hub: return "hub";
    case JsonCategory::adc: return "adc";
    case JsonCategory::admin: return "admin";
    case JsonCategory::api: return "api";
    }
    return {};
}
} // namespace

void Logger::connection_json(std::string_view event, const ConnectionDetails& details) noexcept {
    enqueue_json("connection", event, {}, &details, false);
}

void Logger::event_json(JsonCategory category, std::string_view event, std::initializer_list<JsonField> fields) noexcept {
    const bool traffic = category == JsonCategory::adc || category == JsonCategory::api;
    enqueue_json(category_name(category), event, fields, nullptr, traffic);
}

void Logger::enqueue_json(std::string_view category, std::string_view event, std::initializer_list<JsonField> fields,
                          const ConnectionDetails* connection, bool traffic) noexcept {
    const std::lock_guard lock(mutex_);
    auto& stats = json_status_;
    if (stats.state == SinkState::disabled) { return; }
    if (stats.state == SinkState::unavailable) {
        chat::add_saturating(stats.unavailable_dropped_total);
        return;
    }
    if (stopping_) {
        chat::add_saturating(stats.shutdown_dropped_total);
        return;
    }
    const auto limit = traffic ? max_json_pending - reserved_json_records : max_json_pending;
    if (json_queue_.records.size() >= limit) {
        chat::add_saturating(json_queue_.overflow);
        chat::add_saturating(stats.queue_dropped_total);
    } else {
        try {
            JsonRecord record(category, event, run_id_);
            if (connection) { connection_fields(record, *connection); }
            for (const auto& field : fields) {
                if (const auto* string = std::get_if<std::string_view>(&field.value)) { record.text(field.name, *string); }
                else { record.number(field.name, std::get<std::uint64_t>(field.value)); }
            }
            json_queue_.records.push_back({std::move(record).finish()});
        } catch (...) { chat::add_saturating(stats.format_dropped_total); }
    }
    json_queue_.notify_one();
}

} // namespace dc24h::logging

