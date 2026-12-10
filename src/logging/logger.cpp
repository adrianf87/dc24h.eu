#include "dc24h/logging/logger.hpp"

#include <fcntl.h>
#include <sys/file.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>

#include <utf8proc.h>

#include <algorithm>
#include <limits>
#include <cerrno>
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
    void text(std::string_view key, std::string_view value) { append_key(key); line_ += json_string(value); }
    void number(std::string_view key, auto value) { append_key(key); line_ += std::to_string(value); }
    void flag(std::string_view key, bool value) { append_key(key); line_ += value ? "true" : "false"; }
    std::string finish() && { line_ += "}\n"; return std::move(line_); }

private:
    void append_key(std::string_view key) {
        line_ += ",\"";
        line_ += key;
        line_ += "\":";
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

struct stat file_status(int fd) {
    struct stat state{};
    if (::fstat(fd, &state) != 0) {
        throw std::system_error(errno, std::generic_category(), "Cannot inspect configured log file");
    }
    return state;
}

void check_private_log(const struct stat& state) {
    if (!S_ISREG(state.st_mode) || state.st_nlink != 1) {
        throw std::runtime_error("Configured log destination must be a regular file with one link");
    }
    if (state.st_uid != ::geteuid() || (state.st_mode & 07777) != 0600) {
        throw std::runtime_error("Configured log file must be private");
    }
}

bool same_inode(const struct stat& first, const struct stat& second) noexcept {
    return first.st_dev == second.st_dev && first.st_ino == second.st_ino;
}

int open_log_file(const std::string& path) {
    if (path.find('\0') != std::string::npos) {
        throw std::invalid_argument("Log file path contains a NUL byte");
    }
    constexpr int flags = O_WRONLY | O_APPEND | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY;
    const int created = ::open(path.c_str(), flags | O_CREAT | O_EXCL, 0600);
    int fd = created;
    struct stat named{};
    if (fd < 0 && errno == EEXIST) {
        if (::lstat(path.c_str(), &named) != 0) {
            throw std::system_error(errno, std::generic_category(), "Cannot inspect configured log file");
        }
        check_private_log(named);
        fd = ::open(path.c_str(), flags);
    }
    if (fd < 0) {
        throw std::system_error(errno, std::generic_category(), "Cannot open configured log file");
    }
    try {
        if (created >= 0 && ::fchmod(fd, 0600) != 0) {
            throw std::runtime_error("Configured log file must be private");
        }
        const auto opened = file_status(fd);
        check_private_log(opened);
        if (created < 0 && !same_inode(named, opened)) {
            throw std::runtime_error("Configured log file changed while opening");
        }
    } catch (...) {
        ::close(fd);
        throw;
    }
    return fd;
}

void check_distinct_log(const struct stat& state, int text_fd) {
    struct stat text{};
    if (text_fd >= 0 && ::fstat(text_fd, &text) == 0 && same_inode(state, text)) {
        throw std::runtime_error("Text log, connection log and its backup require separate paths");
    }
}

void check_connection_backup(const std::string& backup, int text_fd) {
    struct stat state{};
    if (::lstat(backup.c_str(), &state) == 0) {
        check_private_log(state);
        check_distinct_log(state, text_fd);
    } else if (errno != ENOENT) {
        throw std::system_error(errno, std::generic_category(), "Cannot inspect connection log backup");
    }
}

int open_connection_log(const std::string& path, int text_fd) {
    const int fd = open_log_file(path);
    try {
        check_distinct_log(file_status(fd), text_fd);
        check_connection_backup(path + connection_log_backup_suffix, text_fd);
        if (::flock(fd, LOCK_EX | LOCK_NB) != 0) {
            throw std::system_error(errno, std::generic_category(), "Cannot lock connection log");
        }
        return fd;
    } catch (...) {
        ::close(fd);
        throw;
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

Logger::Logger(i18n::Language language) : Logger(Options{Level::info, {}, language}) {}

Logger::Logger(Options options)
    : json_path_(std::move(options.connection_json_path)), run_id_(next_run_id.fetch_add(1, std::memory_order_relaxed)),
      level_(options.level), language_(options.language), connections_(options.connections), chat_(options.chat) {
    if (level_ != Level::info && level_ != Level::warning && level_ != Level::error && level_ != Level::off) {
        throw std::invalid_argument("Invalid log level");
    }
    if (options.file_path.empty()) { stderr_.emplace(); }
    else { file_fd_ = open_log_file(options.file_path); }
    try {
        if (!json_path_.empty()) {
            try { json_fd_ = open_connection_log(json_path_, stderr_ ? stderr_->fd() : file_fd_); }
            catch (...) { warning("Connection JSON sink unavailable at startup"); }
            json_available_.store(json_fd_ >= 0, std::memory_order_relaxed);
        }
        writer_ = std::jthread([this] { writer_loop(); });
    }
    catch (...) {
        if (json_fd_ >= 0) { ::close(json_fd_); }
        if (file_fd_ >= 0) { ::close(file_fd_); }
        throw;
    }
}

Logger::~Logger() {
    drain_deadline_.store(Clock::now() + drain_budget);
    try {
        const std::lock_guard lock(mutex_);
        report_suppressed_unlocked();
        report_chat_suppressed_unlocked();
        report_security_suppressed_unlocked();
        stopping_ = true;
    } catch (...) { /* Best effort during shutdown too. */ }
    { const std::lock_guard lock(mutex_); stopping_ = true; }
    wake_.notify_one();
    if (writer_.joinable()) { writer_.join(); }
    if (json_fd_ >= 0) { ::close(json_fd_); }
    if (file_fd_ >= 0) { ::close(file_fd_); }
}

void Logger::flush() {
    std::unique_lock lock(mutex_);
    drained_.wait(lock, [this] { return pending_.empty() && json_pending_.empty() && !writing_ && queue_dropped_ == 0 && json_dropped_ == 0; });
}

void Logger::writer_loop() noexcept {
    sigset_t signals;
    ::sigemptyset(&signals);
    ::sigaddset(&signals, SIGPIPE);
    (void)::pthread_sigmask(SIG_BLOCK, &signals, nullptr);
    auto next_json_drop_report = std::chrono::steady_clock::time_point{};
    for (;;) {
        std::string line;
        bool json = false;
        try {
            std::unique_lock lock(mutex_);
            wake_.wait(lock, [this] { return stopping_ || !pending_.empty() || !json_pending_.empty() || queue_dropped_ != 0 || json_dropped_ != 0; });
            if (Clock::now() >= drain_deadline_.load()) {
                pending_.clear();
                json_pending_.clear();
                queue_dropped_ = json_dropped_ = 0;
                drained_.notify_all();
                return;
            }
            if (!pending_.empty()) {
                line = std::move(pending_.front());
                pending_.pop_front();
            } else if (json_dropped_ != 0 &&
                       (json_pending_.empty() || std::chrono::steady_clock::now() >= next_json_drop_report)) {
                json = true;
                JsonRecord record("logging", "records_dropped", run_id_);
                record.number("count", std::exchange(json_dropped_, 0));
                line = std::move(record).finish();
                next_json_drop_report = std::chrono::steady_clock::now() + std::chrono::seconds(1);
            } else if (!json_pending_.empty()) {
                json = true;
                line = std::move(json_pending_.front());
                json_pending_.pop_front();
            } else if (queue_dropped_ != 0) {
                const auto count = std::exchange(queue_dropped_, 0);
                const auto severity = level_ == Level::error ? "ERROR" : "WARN";
                line = log_line(severity, "Log queue records dropped=" + std::to_string(count), language_);
            } else if (stopping_) {
                drained_.notify_all();
                return;
            }
            writing_ = true;
        } catch (...) {
            // Allocation failure in a best-effort logger must not terminate
            // the process. The next wakeup or shutdown can retry the drain.
            std::lock_guard lock(mutex_);
            queue_dropped_ = 0;
            json_dropped_ = 0;
            writing_ = false;
            drained_.notify_all();
            if (stopping_ && pending_.empty() && json_pending_.empty()) return;
            continue;
        }
        if (json) { write_json_line(line); }
        else { write_text_line(line); }
        {
            const std::lock_guard lock(mutex_);
            writing_ = false;
            if (pending_.empty() && json_pending_.empty() && queue_dropped_ == 0 && json_dropped_ == 0) { drained_.notify_all(); }
        }
    }
}

void Logger::write_text_line(std::string_view line) noexcept {
    constexpr std::chrono::milliseconds write_budget{250};
    const auto write_deadline = Clock::now() + write_budget;
    while (!line.empty() && Clock::now() < std::min(write_deadline, drain_deadline_.load())) {
        const auto count = stderr_ ? stderr_->write(line) : ::write(file_fd_, line.data(), line.size());
        if (count > 0) { line.remove_prefix(static_cast<std::size_t>(count)); continue; }
        if (count < 0 && errno == EINTR) { continue; }
        if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) && stderr_) {
            pollfd ready{stderr_->fd(), POLLOUT, 0};
            const auto deadline = std::min(write_deadline, drain_deadline_.load());
            const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now()).count();
            if (remaining > 0 && ::poll(&ready, 1, static_cast<int>(remaining)) > 0 && (ready.revents & POLLOUT) != 0) { continue; }
        }
        break;
    }
}

void Logger::write_json_line(const std::string& line) noexcept {
    if (json_fd_ < 0) { return; }
    // One bounded private backup; the installer ensures the directory is trusted.
    constexpr auto max_bytes = 16 * 1024 * 1024;
    try {
        const auto state = file_status(json_fd_);
        if (state.st_size >= max_bytes) {
            const auto backup = json_path_ + connection_log_backup_suffix;
            const auto text_fd = stderr_ ? stderr_->fd() : file_fd_;
            struct stat named{};
            if (::lstat(json_path_.c_str(), &named) != 0 || !same_inode(state, named)) {
                throw std::runtime_error("Connection log was moved or replaced");
            }
            check_private_log(named);
            check_connection_backup(backup, text_fd);
            if (::rename(json_path_.c_str(), backup.c_str()) != 0) {
                throw std::system_error(errno, std::generic_category(), "Cannot rotate connection log");
            }
            const auto next = open_connection_log(json_path_, text_fd);
            ::close(json_fd_);
            json_fd_ = next;
        }
        // Handle disk errors without blocking or terminating the reactor.
        std::size_t done = 0;
        while (done < line.size()) {
            if (Clock::now() >= drain_deadline_.load()) { return; }
            const auto count = ::write(json_fd_, line.data() + done, line.size() - done);
            if (count < 0 && errno == EINTR) { continue; }
            if (count <= 0) { throw std::runtime_error("write"); }
            done += static_cast<std::size_t>(count);
        }
    } catch (...) {
        ::close(json_fd_);
        json_fd_ = -1;
        json_available_.store(false, std::memory_order_relaxed);
        warning("Connection JSON sink disabled after I/O error");
    }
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
    if (!connection_json_enabled()) { return; }
    try {
        const std::lock_guard lock(mutex_);
        const auto limit = traffic ? max_json_pending - reserved_json_records : max_json_pending;
        if (json_pending_.size() >= limit) {
            if (json_dropped_ != std::numeric_limits<std::uint64_t>::max()) { ++json_dropped_; }
        } else {
            JsonRecord record(category, event, run_id_);
            if (connection) { connection_fields(record, *connection); }
            for (const auto& field : fields) {
                if (const auto* string = std::get_if<std::string_view>(&field.value)) { record.text(field.name, *string); }
                else { record.number(field.name, std::get<std::uint64_t>(field.value)); }
            }
            json_pending_.push_back(std::move(record).finish());
        }
        wake_.notify_one();
    } catch (...) { /* Diagnostics must never stop the reactor. */ }
}

void Logger::info(std::string_view message) noexcept {
    if (level_ == Level::info) { write("INFO", message); }
}
void Logger::warning(std::string_view message) noexcept {
    if (level_ == Level::info || level_ == Level::warning) { write("WARN", message); }
}
void Logger::error(std::string_view message) noexcept {
    if (level_ != Level::off) { write("ERROR", message); }
}

void Logger::write(const char* level, std::string_view message) noexcept {
    // Errors from a log sink must never stop the network or signal shutdown.
    try {
        const std::lock_guard lock(mutex_);
        write_unlocked(level, message);
    } catch (...) {
        // Best effort only.
    }
}

void Logger::write_unlocked(const char* severity, std::string_view message) {
    // Caller holds mutex_; no filesystem/pipe writes on the reactor thread.
    if (pending_.size() >= max_pending_records) {
        if (queue_dropped_ != std::numeric_limits<std::uint64_t>::max()) { ++queue_dropped_; }
        wake_.notify_one();
        return;
    }
    pending_.push_back(log_line(severity, message, language_));
    wake_.notify_one();
}

void Logger::report_suppressed_unlocked() {
    if (connection_suppressed_ == 0) { return; }
    const auto suppressed = std::exchange(connection_suppressed_, 0);
    write_unlocked("WARN", "Connection log events suppressed=" + std::to_string(suppressed));
}

void Logger::report_security_suppressed_unlocked() {
    if (security_suppressed_ == 0) { return; }
    const auto suppressed = std::exchange(security_suppressed_, 0);
    write_unlocked("WARN", "Suppressed security records=" + std::to_string(suppressed));
}

void Logger::record_security_unlocked(std::string_view action) {
    if (level_ != Level::info && level_ != Level::warning) { return; }
    const auto now = std::chrono::steady_clock::now();
    if (!security_window_started_ || now - security_window_ >= std::chrono::seconds(1)) {
        report_security_suppressed_unlocked();
        security_window_ = now;
        security_window_started_ = true;
        security_emitted_ = 0;
    }
    if (security_emitted_ == 32) {
        if (security_suppressed_ != std::numeric_limits<std::uint64_t>::max()) { ++security_suppressed_; }
        return;
    }
    ++security_emitted_;
    write_unlocked("WARN", "Security record=" + std::string(action));
}

void Logger::connection(ConnectionEvent event, std::uint64_t id, bool secure) noexcept {
    const auto action = event_name(event);
    if (action.empty()) { return; }
    try {
        const std::lock_guard lock(mutex_);
        if (security_outcome(event)) { record_security_unlocked(action); }
        if (!connection_enabled()) { return; }
        const auto now = std::chrono::steady_clock::now();
        if (!window_started_ || now - connection_window_ >= std::chrono::seconds(1)) {
            report_suppressed_unlocked();
            connection_window_ = now;
            window_started_ = true;
            connection_emitted_ = 0;
        }
        if (connection_emitted_ == 64) {
            if (connection_suppressed_ != std::numeric_limits<std::uint64_t>::max()) { ++connection_suppressed_; }
            return;
        }
        ++connection_emitted_;
        write_unlocked("INFO", "Connection id=" + std::to_string(id) +
                       " transport=" + (secure ? "ADCS" : "ADC") +
                       " event=" + std::string(action));
    } catch (...) { /* Peer logging must not stop the reactor. */ }
}

void Logger::report_chat_suppressed_unlocked() {
    if (chat_suppressed_ == 0) { return; }
    const auto count = std::exchange(chat_suppressed_, 0);
    write_unlocked("WARN", "Chat log events suppressed=" + std::to_string(count));
}
void Logger::chat_event(chat::Event event) noexcept {
    const auto index = static_cast<std::size_t>(event);
    if (!chat_ || level_ != Level::info || index >= chat::event_names.size()) { return; }
    try {
        const std::lock_guard lock(mutex_);
        const auto now = std::chrono::steady_clock::now();
        if (!chat_window_started_ || now - chat_window_ >= std::chrono::seconds(1)) {
            report_chat_suppressed_unlocked();
            chat_window_ = now;
            chat_window_started_ = true;
            chat_emitted_ = 0;
        }
        if (chat_emitted_ == 32) { chat::add_saturating(chat_suppressed_); return; }
        ++chat_emitted_;
        write_unlocked("INFO", "Chat event=" + std::string(chat::event_names[index]));
    } catch (...) { /* Best effort; accounting and dispatch never depend on I/O. */ }
}
} // namespace dc24h::logging
