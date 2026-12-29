#include "json_record.hpp"

namespace dc24h::logging {
using namespace logger_detail;

#ifdef _WIN32
Logger::Queue::Queue() = default;
Logger::Queue::~Queue() = default;
void Logger::Queue::notify_one() noexcept { wake_.notify_one(); }
void Logger::Queue::wait(std::unique_lock<std::mutex>& lock, Clock::time_point deadline) noexcept {
    if (deadline == Clock::time_point::max()) { wake_.wait(lock); }
    else { (void)wake_.wait_until(lock, deadline); }
}
#else
Logger::Queue::Queue() {
    // GCC 11's ThreadSanitizer tracks pthread_cond_timedwait but misses the
    // mutex release in pthread_cond_clockwait. Keep the queue on the monotonic clock.
    pthread_condattr_t attributes;
    int error = ::pthread_condattr_init(&attributes);
    if (error == 0) {
        error = ::pthread_condattr_setclock(&attributes, CLOCK_MONOTONIC);
        if (error == 0) { error = ::pthread_cond_init(&wake_, &attributes); }
        (void)::pthread_condattr_destroy(&attributes);
    }
    if (error != 0) { throw std::system_error(error, std::generic_category(), "Cannot start log writer"); }
}

Logger::Queue::~Queue() { (void)::pthread_cond_destroy(&wake_); }

void Logger::Queue::notify_one() noexcept { (void)::pthread_cond_signal(&wake_); }

void Logger::Queue::wait(std::unique_lock<std::mutex>& lock, Clock::time_point deadline) noexcept {
    auto* const mutex = lock.mutex()->native_handle();
    if (deadline == Clock::time_point::max()) {
        (void)::pthread_cond_wait(&wake_, mutex);
        return;
    }
    const auto since_epoch = deadline.time_since_epoch();
    const auto seconds = std::chrono::floor<std::chrono::seconds>(since_epoch);
    const auto nanoseconds = std::chrono::duration_cast<std::chrono::nanoseconds>(since_epoch - seconds);
    const timespec until{static_cast<time_t>(seconds.count()), static_cast<long>(nanoseconds.count())};
    (void)::pthread_cond_timedwait(&wake_, mutex, &until);
}
#endif

Logger::Record Logger::take_record(Queue& queue, bool json, Clock::time_point now) {
    if (queue.overflow != 0 && (queue.records.empty() || now >= queue.next_overflow_report)) {
        Record report;
        if (json) {
            JsonRecord record("logging", "records_dropped", run_id_);
            record.number("count", queue.overflow);
            report.line = std::move(record).finish();
        } else {
            const auto severity = level_ == Level::error ? "ERROR" : "WARN";
            report.line = log_line(severity, "Log queue records dropped=" + std::to_string(queue.overflow) +
                                   " info=" + std::to_string(text_overflow_.info) +
                                   " warn=" + std::to_string(text_overflow_.warning) +
                                   " error=" + std::to_string(text_overflow_.error), language_);
            text_overflow_ = {};
        }
        queue.overflow = 0;
        queue.next_overflow_report = now + report_interval;
        return report;
    }
    auto record = std::move(queue.records.front());
    queue.records.pop_front();
    return record;
}

void Logger::discard(Queue& queue, bool json, bool shutdown) noexcept {
    auto& stats = json ? json_status_ : text_status_;
    auto& dropped = shutdown ? stats.shutdown_dropped_total : stats.unavailable_dropped_total;
    chat::add_saturating(dropped, queue.records.size());
    if (!json) {
        const auto result = shutdown ? RecordResult::shutdown : RecordResult::disconnected;
        for (const auto& record : queue.records) { resolve_summary(record, result); }
        text_overflow_ = {};
        for (auto& budget : budgets_) {
            chat::add_saturating(budget.stats.undelivered_total, std::exchange(budget.pending, 0));
        }
    }
    queue.records.clear();
    queue.overflow = 0;
}

void Logger::resolve_summary(const Record& record, RecordResult result) noexcept {
    if (record.summary == RateKind::none) { return; }
    auto& stats = budgets_[static_cast<std::size_t>(record.summary)].stats;
    auto& total = result == RecordResult::complete ? stats.reported_total : stats.undelivered_total;
    chat::add_saturating(total, record.suppressed);
}

} // namespace dc24h::logging
