#include "internal.hpp"

namespace dc24h::logging {
using namespace logger_detail;

void Logger::info(std::string_view message) noexcept {
    if (level_ == Level::info) { write(Level::info, message); }
}
void Logger::warning(std::string_view message) noexcept {
    if (level_ == Level::info || level_ == Level::warning) { write(Level::warning, message); }
}
void Logger::error(std::string_view message) noexcept {
    if (level_ != Level::off) { write(Level::error, message); }
}

void Logger::write(Level severity, std::string_view message) noexcept {
    const std::lock_guard lock(mutex_);
    write_unlocked(severity, message);
}

void Logger::write_unlocked(Level severity, std::string_view message) noexcept {
    auto& stats = text_status_;
    if (stats.state == SinkState::unavailable) {
        chat::add_saturating(stats.unavailable_dropped_total);
        return;
    }
    if (stopping_) {
        chat::add_saturating(stats.shutdown_dropped_total);
        return;
    }
    const auto limit = max_pending_records - (severity == Level::error ? 0 : reserved_error_records) -
        (severity == Level::info ? reserved_warning_records : 0);
    if (text_queue_.records.size() >= limit) {
        auto count = [severity](SeverityDrops& drops) -> std::uint64_t& {
            if (severity == Level::info) { return drops.info; }
            return severity == Level::warning ? drops.warning : drops.error;
        };
        chat::add_saturating(count(text_overflow_));
        chat::add_saturating(count(stats.queue_dropped_by_level));
        chat::add_saturating(text_queue_.overflow);
        chat::add_saturating(stats.queue_dropped_total);
    } else {
        const auto name = severity == Level::info ? "INFO" : severity == Level::warning ? "WARN" : "ERROR";
        try { text_queue_.records.push_back({log_line(name, message, language_)}); }
        catch (...) { chat::add_saturating(stats.format_dropped_total); }
    }
    text_queue_.notify_one();
}

} // namespace dc24h::logging
