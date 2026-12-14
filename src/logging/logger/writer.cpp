#include "internal.hpp"

namespace dc24h::logging {
using namespace logger_detail;

void Logger::writer_loop(bool json) noexcept {
    auto& queue = json ? json_queue_ : text_queue_;
    auto& stats = json ? json_status_ : text_status_;
    auto& output = json ? *json_output_ : *text_output_;
    for (;;) {
        Record record;
        {
            std::unique_lock lock(mutex_);
            const auto now = Clock::now();
            if (now >= drain_deadline_.load()) {
                discard(queue, json, true);
                break;
            }
            if (stats.state == SinkState::unavailable) { break; }
            if (!json) { schedule_reports(now); }
            if (queue.records.empty() && queue.overflow == 0) {
                drained_.notify_all();
                if (stopping_ && (json || next_report() == Clock::time_point::max())) { break; }
                const auto deadline = drain_deadline_.load();
                queue.wait(lock, json ? deadline : std::min(next_report(), deadline));
                continue;
            }
            try { record = take_record(queue, json, now); }
            catch (...) {
                chat::add_saturating(stats.format_dropped_total);
                queue.overflow = 0;
                if (!json) { text_overflow_ = {}; }
                continue;
            }
            queue.busy = true;
        }
        write_output(json, record, output.write(record.line, drain_deadline_));
        {
            const std::lock_guard lock(mutex_);
            queue.busy = false;
            drained_.notify_all();
        }
    }
    // Once the last record has an outcome, close IPC. An uninterruptible
    // file operation can outlive the hub, but never holds up this join.
    output.finish(std::min(drain_deadline_.load(), Clock::now() + drain_budget));
}

void Logger::write_output(bool json, const Record& record, RecordResult result) noexcept {
    const char* message = nullptr;
    std::string_view event;
    {
        const std::lock_guard lock(mutex_);
        auto& stats = json ? json_status_ : text_status_;
        resolve_summary(record, result);
        switch (result) {
        case RecordResult::complete: chat::add_saturating(stats.written_total); break;
        case RecordResult::shutdown: chat::add_saturating(stats.shutdown_dropped_total); break;
        case RecordResult::partial:
            chat::add_saturating(stats.partial_records_total);
            [[fallthrough]];
        case RecordResult::disconnected:
        case RecordResult::unwritten: chat::add_saturating(stats.write_failed_total); break;
        }
        if (result == RecordResult::shutdown) { return; }
        if (json) {
            if (result == RecordResult::complete) { return; }
            stats.state = SinkState::unavailable;
            json_available_.store(false, std::memory_order_relaxed);
            discard(json_queue_, true, false);
            message = result == RecordResult::partial ? "Connection JSON sink disabled after a partial record" :
                "Connection JSON sink disabled after I/O error";
        } else if (result == RecordResult::complete) {
            stats.state = SinkState::healthy;
            if (std::exchange(text_failure_reported_, false)) {
                message = "Text logging recovered";
                event = "text_sink_recovered";
            }
        } else {
            const auto now = Clock::now();
            if (result == RecordResult::disconnected) {
                stats.state = SinkState::unavailable;
                discard(text_queue_, false, false);
                message = "Text log write failed";
                event = "text_sink_unavailable";
            } else {
                if (stats.state == SinkState::healthy && now >= next_text_failure_report_) {
                    next_text_failure_report_ = now + std::chrono::seconds(5);
                    text_failure_reported_ = true;
                    message = "Text log write failed";
                    event = "text_sink_degraded";
                }
                stats.state = SinkState::degraded;
            }
        }
    }
    if (!message) { return; }
    if (json) { report_sink_warning(message); }
    else {
        if (!uses_stderr() || result == RecordResult::complete) {
            try { report_diagnostic(i18n::translate(message, language_), true); }
            catch (...) { /* Diagnostics never stop logging. */ }
        }
        if (connection_json_enabled()) { enqueue_json("logging", event, {}, nullptr, false); }
    }
}

void Logger::report_sink_warning(std::string_view message) noexcept {
    try { report_diagnostic(i18n::translate(message, language_), true); }
    catch (...) { /* Diagnostics never stop logging. */ }
    if (!uses_stderr()) { warning(message); }
}

} // namespace dc24h::logging
