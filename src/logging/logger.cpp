#include "dc24h/logging/logger.hpp"
#include "dc24h/logging/stderr_sink.hpp"
#include "log_writer.hpp"

#include <utf8proc.h>

#include <algorithm>
#include <cstdio>
#include <ctime>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>

namespace dc24h::logging {
namespace {
using Clock = std::chrono::steady_clock;
constexpr std::chrono::seconds drain_budget{1};
constexpr std::size_t max_message_bytes = 1024;
constexpr std::size_t max_pending_records = 256;
constexpr std::size_t reserved_warning_records = 16;
constexpr std::size_t reserved_error_records = 16;
constexpr std::chrono::seconds report_interval{1};
constexpr std::size_t max_json_pending = 2048;
constexpr std::size_t reserved_json_records = 256;
std::atomic<std::uint64_t> next_run_id{1};

std::string sanitize(std::string_view text, bool clipped) {
    std::string result;
    result.reserve(std::min(text.size(), max_message_bytes));
    std::size_t offset = 0;
    while (offset < text.size() && result.size() < max_message_bytes) {
        utf8proc_int32_t codepoint{};
        const auto consumed = utf8proc_iterate(
            reinterpret_cast<const utf8proc_uint8_t*>(text.data() + offset),
            static_cast<utf8proc_ssize_t>(std::min<std::size_t>(4, text.size() - offset)), &codepoint);
        if (consumed <= 0) { result += '?'; ++offset; continue; }
        const auto bytes = static_cast<std::size_t>(consumed);
        const auto category = utf8proc_category(codepoint);
        if (category == UTF8PROC_CATEGORY_CC || category == UTF8PROC_CATEGORY_CF ||
            category == UTF8PROC_CATEGORY_ZL || category == UTF8PROC_CATEGORY_ZP) {
            result += '?';
        } else {
            if (result.size() + bytes > max_message_bytes) { break; }
            result.append(text.data() + offset, bytes);
        }
        offset += bytes;
    }
    if (clipped || offset < text.size()) {
        constexpr std::string_view marker = "...[truncated]";
        while (result.size() + marker.size() > max_message_bytes) {
            auto cut = result.size() - 1;
            while (cut > 0 && (static_cast<unsigned char>(result[cut]) & 0xc0) == 0x80) { --cut; }
            result.resize(cut);
        }
        result += marker;
    }
    return result;
}

std::string log_line(const char* severity, std::string_view message, i18n::Language language) {
    const auto now = std::time(nullptr);
    std::tm utc{};
    char timestamp[32] = "unknown-time";
    if (::gmtime_r(&now, &utc) != nullptr) {
        std::strftime(timestamp, sizeof(timestamp), "%Y-%m-%dT%H:%M:%SZ", &utc);
    }
    std::string line(timestamp);
    line += " [";
    line += severity;
    line += "] ";
    const auto clipped = message.substr(0, std::min(message.size(), max_message_bytes + 4));
    line += sanitize(i18n::translate(clipped, language), clipped.size() < message.size());
    line += '\n';
    return line;
}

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

class JsonRecord {
public:
    JsonRecord(std::string_view category, std::string_view event, std::uint64_t run_id) {
        const auto now = std::chrono::system_clock::now();
        const auto whole_seconds = std::chrono::floor<std::chrono::seconds>(now);
        const auto seconds = std::chrono::system_clock::to_time_t(whole_seconds);
        std::tm utc{};
        char timestamp[32] = "unknown-time";
        if (::gmtime_r(&seconds, &utc)) {
            const auto length = std::strftime(timestamp, sizeof(timestamp), "%Y-%m-%dT%H:%M:%S", &utc);
            const auto milliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(now - whole_seconds).count();
            if (length != 0) {
                std::snprintf(timestamp + length, sizeof(timestamp) - length, ".%03dZ", static_cast<int>(milliseconds));
            }
        }
        line_ = "{\"timestamp\":" + json_string(timestamp);
        text("category", category);
        text("event", event);
        number("pid", ::getpid());
        number("run_id", run_id);
    }
    void text(std::string_view key, std::string_view value) { append_key(key); append(json_string(value)); }
    void number(std::string_view key, auto value) { append_key(key); append(std::to_string(value)); }
    void flag(std::string_view key, bool value) { append_key(key); append(value ? "true" : "false"); }
    std::string finish() && { append("}\n"); return std::move(line_); }

private:
    void append(std::string_view bytes) {
        if (bytes.size() > max_log_record_bytes - line_.size()) { throw std::length_error("Log record too large"); }
        line_ += bytes;
    }
    void append_key(std::string_view key) {
        append(",");
        append(json_string(key));
        append(":");
    }
    std::string line_;
};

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

void report_diagnostic(std::string_view message, bool warning) noexcept {
    if (message.ends_with('\n')) { message.remove_suffix(1); }
    try {
        write_diagnostic_to_stderr(log_line(warning ? "WARN" : "ERROR", message, i18n::Language::us));
    } catch (...) {
        write_diagnostic_to_stderr(warning ? "[WARN] Logging diagnostic unavailable\n" : "[ERROR] Hub process failed\n");
    }
}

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

Logger::Logger(i18n::Language language) : Logger(Options{Level::info, {}, language}) {}

Logger::Logger(Options options)
    : run_id_(next_run_id.fetch_add(1, std::memory_order_relaxed)),
      level_(options.level), language_(options.language), connections_(options.connections), chat_(options.chat) {
    if (level_ != Level::info && level_ != Level::warning && level_ != Level::error && level_ != Level::off) {
        throw std::invalid_argument("Invalid log level");
    }
    const ProtectedLogFiles protected_files(std::move(options.protected_paths), options.configuration_identity);
    std::optional<StderrSink> stderr_sink;
    std::optional<LogFile> text;
    if (options.file_path.empty()) {
        uses_stderr_ = true;
        if (level_ != Level::off || !options.connection_json_path.empty()) { stderr_sink.emplace(); }
    } else {
        text.emplace(options.file_path, protected_files, false);
        struct stat output{}, standard_error{};
        uses_stderr_ = ::fstat(text->fd(), &output) == 0 && ::fstat(STDERR_FILENO, &standard_error) == 0 &&
            storage::identity(output) == storage::identity(standard_error);
    }
    const int text_fd = text ? text->fd() : stderr_sink ? stderr_sink->fd() : -1;
    if (level_ != Level::off) {
        text_status_.state = SinkState::unavailable;
        if (text_fd >= 0) {
            text_output_ = std::make_unique<LogWriter>(text_fd, stderr_sink && stderr_sink->is_socket(), text ? &*text : nullptr);
            text_status_.state = SinkState::healthy;
        }
    }

    if (!options.connection_json_path.empty()) {
        json_status_.state = SinkState::unavailable;
        try {
            LogFile json(options.connection_json_path, protected_files, true, text ? &*text : nullptr, text_fd);
            json_output_ = std::make_unique<LogWriter>(json.fd(), false, &json);
            json_status_.state = SinkState::healthy;
            json_available_.store(true, std::memory_order_relaxed);
        } catch (...) { report_sink_warning("Connection JSON sink unavailable at startup"); }
    }
    if (text_status_.state == SinkState::unavailable && connection_json_enabled()) {
        enqueue_json("logging", "text_sink_unavailable", {}, nullptr, false);
    }
    try {
        if (text_output_) { text_writer_ = std::jthread([this] { writer_loop(false); }); }
        if (json_output_) { json_writer_ = std::jthread([this] { writer_loop(true); }); }
    } catch (...) {
        stop();
        throw;
    }
}

Logger::~Logger() { stop(); }

void Logger::stop() noexcept {
    const std::lock_guard stopping_lock(stop_mutex_);
    {
        const std::lock_guard lock(mutex_);
        if (stopping_) { return; }
        drain_deadline_.store(Clock::now() + drain_budget);
        stopping_ = true;
    }
    text_queue_.notify_one();
    json_queue_.notify_one();
    if (text_writer_.joinable()) { text_writer_.join(); }
    if (json_writer_.joinable()) { json_writer_.join(); }
    // Also cover a sink with no dispatcher and an interrupted constructor.
    const std::lock_guard lock(mutex_);
    discard(text_queue_, false, true);
    discard(json_queue_, true, true);
    drained_.notify_all();
}

void Logger::flush() {
    std::unique_lock lock(mutex_);
    drained_.wait(lock, [this] {
        const auto idle = [](const Queue& queue) { return queue.records.empty() && !queue.busy && queue.overflow == 0; };
        return idle(text_queue_) && idle(json_queue_) &&
            (text_status_.state == SinkState::unavailable || next_report() > Clock::now());
    });
}

SinkSnapshots Logger::sink_snapshot() const {
    const std::lock_guard lock(mutex_);
    return {text_status_, json_status_,
            budgets_[static_cast<std::size_t>(RateKind::connection)].stats,
            budgets_[static_cast<std::size_t>(RateKind::security)].stats,
            budgets_[static_cast<std::size_t>(RateKind::chat)].stats};
}

bool Logger::uses_stderr() const noexcept { return uses_stderr_; }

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
        if (shutdown) {
            for (auto& budget : budgets_) {
                chat::add_saturating(budget.stats.undelivered_total, std::exchange(budget.pending, 0));
            }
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
    if (budget.pending == 0) {
        budget.report_after = std::max(budget.report_after, budget.window_end);
        text_queue_.notify_one();
    }
    chat::add_saturating(budget.pending);
    chat::add_saturating(budget.stats.suppressed_total);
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
