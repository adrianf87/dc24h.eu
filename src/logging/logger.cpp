#include "dc24h/logging/logger.hpp"
#include "dc24h/text/configuration_text.hpp"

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
#include <climits>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>

namespace dc24h::logging {
class LogDirectory {
public:
    explicit LogDirectory(const std::string& path) {
        namespace fs = std::filesystem;
        const auto valid = [](std::string_view value) {
            return !value.empty() && value.size() < PATH_MAX &&
                text::valid_configuration_text(value, text::ConfigurationText::path);
        };
        if (!valid(path)) { throw std::invalid_argument("Configuration path contains invalid UTF-8 or formatting characters"); }
        std::error_code error;
        const auto absolute = fs::absolute(path, error);
        if (error || !valid(absolute.string())) { throw std::invalid_argument("Cannot resolve configured path"); }
        leaf_ = absolute.filename().string();
        if (leaf_.empty() || leaf_ == "." || leaf_ == "..") {
            throw std::invalid_argument("Configuration path must name a file");
        }
        directory_path_ = absolute.parent_path().string();
        fd_ = storage::FileDescriptor(::open(directory_path_.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
        struct stat opened{};
        if (!fd_ || ::fstat(fd_.get(), &opened) != 0) {
            throw std::system_error(errno, std::generic_category(), "Cannot open configured log file");
        }
        identity_ = storage::identity(opened);
        check_location();
    }

    [[nodiscard]] int fd() const noexcept { return fd_.get(); }
    [[nodiscard]] const std::string& leaf() const noexcept { return leaf_; }
    [[nodiscard]] std::string backup() const { return leaf_ + connection_log_backup_suffix; }

    void check_location() const {
        struct stat named{};
        if (::stat(directory_path_.c_str(), &named) != 0 || storage::identity(named) != identity_) {
            throw std::runtime_error("Configured log directory changed");
        }
    }

private:
    storage::FileDescriptor fd_;
    storage::FileIdentity identity_{};
    std::string directory_path_;
    std::string leaf_;
};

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
    return storage::identity(first) == storage::identity(second);
}

std::optional<storage::FileIdentity> protected_identity(const std::string& path) {
    const storage::FileDescriptor fd(::open(path.c_str(), O_PATH | O_CLOEXEC));
    if (!fd) {
        if (errno == ENOENT || errno == ENOTDIR) { return std::nullopt; }
        throw std::runtime_error("Cannot inspect protected log path");
    }
    return storage::identity(file_status(fd.get()));
}

storage::FileDescriptor open_log_file(const LogDirectory& path, int mode, const auto& check_protected) {
    const int flags = mode | O_APPEND | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY;
    path.check_location();
    storage::FileDescriptor file(::openat(path.fd(), path.leaf().c_str(), flags | O_CREAT | O_EXCL, 0600));
    const bool created = static_cast<bool>(file);
    struct stat named{};
    if (!file && errno == EEXIST) {
        if (::fstatat(path.fd(), path.leaf().c_str(), &named, AT_SYMLINK_NOFOLLOW) != 0) {
            throw std::system_error(errno, std::generic_category(), "Cannot inspect configured log file");
        }
        check_private_log(named);
        check_protected(named);
        file = storage::FileDescriptor(::openat(path.fd(), path.leaf().c_str(), flags));
    }
    if (!file) {
        throw std::system_error(errno, std::generic_category(), "Cannot open configured log file");
    }
    const auto opened = file_status(file.get());
    check_protected(opened);
    if (!created && !same_inode(named, opened)) {
        throw std::runtime_error("Configured log file changed while opening");
    }
    path.check_location();
    struct stat current{};
    if (::fstatat(path.fd(), path.leaf().c_str(), &current, AT_SYMLINK_NOFOLLOW) != 0 || !same_inode(current, opened)) {
        throw std::runtime_error("Configured log file changed while opening");
    }
    if (created && ::fchmod(file.get(), 0600) != 0) {
        throw std::runtime_error("Configured log file must be private");
    }
    check_private_log(file_status(file.get()));
    return file;
}

void check_distinct_log(const struct stat& state, int text_fd) {
    struct stat text{};
    if (text_fd >= 0 && ::fstat(text_fd, &text) == 0 && same_inode(state, text)) {
        throw std::runtime_error("Text log, connection log and its backup require separate paths");
    }
}

void check_connection_backup(const LogDirectory& path, int text_fd, const auto& check_protected) {
    const auto backup = path.backup();
    struct stat state{};
    if (::fstatat(path.fd(), backup.c_str(), &state, AT_SYMLINK_NOFOLLOW) == 0) {
        check_private_log(state);
        check_distinct_log(state, text_fd);
        check_protected(state);
    } else if (errno != ENOENT) {
        throw std::system_error(errno, std::generic_category(), "Cannot inspect connection log backup");
    }
}

storage::FileDescriptor open_connection_log(const LogDirectory& path, int text_fd, const auto& check_protected) {
    auto file = open_log_file(path, O_RDWR, check_protected);
    if (::flock(file.get(), LOCK_EX | LOCK_NB) != 0) {
        throw std::system_error(errno, std::generic_category(), "Cannot lock connection log");
    }
    const auto state = file_status(file.get());
    check_distinct_log(state, text_fd);
    check_connection_backup(path, text_fd, check_protected);
    if (state.st_size > 0) {
        char last{};
        ssize_t count{};
        do { count = ::pread(file.get(), &last, 1, state.st_size - 1); } while (count < 0 && errno == EINTR);
        if (count != 1 || last != '\n') { throw std::runtime_error("Connection log ends in an incomplete record"); }
    }
    return file;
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

Logger::Logger(i18n::Language language) : Logger(Options{Level::info, {}, language}) {}

Logger::Logger(Options options)
    : json_path_(std::move(options.connection_json_path)), protected_paths_(std::move(options.protected_paths)),
      run_id_(next_run_id.fetch_add(1, std::memory_order_relaxed)),
      level_(options.level), language_(options.language), connections_(options.connections), chat_(options.chat) {
    if (level_ != Level::info && level_ != Level::warning && level_ != Level::error && level_ != Level::off) {
        throw std::invalid_argument("Invalid log level");
    }
    if (options.configuration_identity) { protected_files_.push_back(*options.configuration_identity); }
    for (const auto& path : protected_paths_) {
        if (const auto identity = protected_identity(path)) { protected_files_.push_back(*identity); }
    }
    const auto check_protected = [this](const struct stat& state) { check_protected_file(state); };
    if (options.file_path.empty()) { stderr_.emplace(); }
    else { file_fd_ = open_log_file(LogDirectory(options.file_path), O_WRONLY, check_protected).release(); }
    if (level_ != Level::off) {
        sinks_.text.state = stderr_ && stderr_->fd() < 0 ? SinkState::unavailable : SinkState::healthy;
    }
    try {
        if (!json_path_.empty()) {
            try {
                json_directory_ = std::make_unique<LogDirectory>(json_path_);
                json_fd_ = open_connection_log(*json_directory_, stderr_ ? stderr_->fd() : file_fd_, check_protected).release();
            }
            catch (...) { report_sink_warning("Connection JSON sink unavailable at startup"); }
            sinks_.json.state = json_fd_ >= 0 ? SinkState::healthy : SinkState::unavailable;
            json_available_.store(json_fd_ >= 0, std::memory_order_relaxed);
        }
        if (sinks_.text.state == SinkState::unavailable && connection_json_enabled()) {
            enqueue_json("logging", "text_sink_unavailable", {}, nullptr, false);
        }
        writer_ = std::jthread([this] { writer_loop(); });
    }
    catch (...) {
        if (json_fd_ >= 0) { ::close(json_fd_); }
        if (file_fd_ >= 0) { ::close(file_fd_); }
        throw;
    }
}

void Logger::check_protected_file(const struct stat& status) const {
    const auto identity = storage::identity(status);
    constexpr auto message = "Log file cannot target configuration or credential files";
    if (std::ranges::find(protected_files_, identity) != protected_files_.end()) { throw std::runtime_error(message); }
    for (const auto& path : protected_paths_) {
        if (protected_identity(path) == identity) { throw std::runtime_error(message); }
    }
}

Logger::~Logger() {
    stop();
    if (json_fd_ >= 0) { ::close(json_fd_); }
    if (file_fd_ >= 0) { ::close(file_fd_); }
}

void Logger::stop() noexcept {
    if (!writer_.joinable()) { return; }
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
    writer_.join();
}

void Logger::flush() {
    std::unique_lock lock(mutex_);
    drained_.wait(lock, [this] { return pending_.empty() && json_pending_.empty() && !writing_ && queue_dropped_ == 0 && json_dropped_ == 0; });
}

SinkSnapshots Logger::sink_snapshot() const {
    const std::lock_guard lock(mutex_);
    return sinks_;
}

bool Logger::uses_stderr() const noexcept {
    if (stderr_) { return true; }
    struct stat text{}, standard_error{};
    return file_fd_ >= 0 && ::fstat(file_fd_, &text) == 0 && ::fstat(STDERR_FILENO, &standard_error) == 0 &&
        same_inode(text, standard_error);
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
                chat::add_saturating(sinks_.text.shutdown_dropped_total, pending_.size());
                chat::add_saturating(sinks_.json.shutdown_dropped_total, json_pending_.size());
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
            chat::add_saturating((json ? sinks_.json : sinks_.text).format_dropped_total);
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

Logger::RecordResult Logger::write_record(std::string_view line, int fd, const StderrSink* stderr) const noexcept {
    constexpr std::chrono::milliseconds write_budget{250};
    const auto write_deadline = Clock::now() + write_budget;
    bool started = false;
    while (!line.empty() && Clock::now() < std::min(write_deadline, drain_deadline_.load())) {
        const auto count = stderr ? stderr->write(line) : ::write(fd, line.data(), line.size());
        if (count > 0) {
            started = true;
            line.remove_prefix(static_cast<std::size_t>(count));
            continue;
        }
        if (count < 0 && errno == EINTR) { continue; }
        if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) && stderr) {
            pollfd ready{stderr->fd(), POLLOUT, 0};
            const auto deadline = std::min(write_deadline, drain_deadline_.load());
            const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now()).count();
            if (remaining > 0) {
                const int available = ::poll(&ready, 1, static_cast<int>(remaining));
                if ((available > 0 && (ready.revents & POLLOUT) != 0) || (available < 0 && errno == EINTR)) { continue; }
            }
        }
        break;
    }
    if (line.empty()) { return RecordResult::complete; }
    if (started) { return RecordResult::partial; }
    return Clock::now() >= drain_deadline_.load() ? RecordResult::shutdown : RecordResult::unwritten;
}

void Logger::count_result(SinkSnapshot& snapshot, RecordResult result) noexcept {
    switch (result) {
    case RecordResult::complete: chat::add_saturating(snapshot.written_total); break;
    case RecordResult::shutdown: chat::add_saturating(snapshot.shutdown_dropped_total); break;
    case RecordResult::partial:
        chat::add_saturating(snapshot.partial_records_total);
        [[fallthrough]];
    case RecordResult::unwritten: chat::add_saturating(snapshot.write_failed_total); break;
    }
}

void Logger::write_text_line(std::string_view line) noexcept {
    const StderrSink* stderr = stderr_ ? &*stderr_ : nullptr;
    auto result = RecordResult::complete;
    if (text_needs_newline_) { result = write_record("\n", file_fd_, stderr); }
    if (result == RecordResult::complete) {
        result = write_record(line, file_fd_, stderr);
        text_needs_newline_ = result == RecordResult::partial;
    }
    const char* message = nullptr;
    std::string_view event;
    {
        const std::lock_guard lock(mutex_);
        auto& stats = sinks_.text;
        count_result(stats, result);
        if (result == RecordResult::complete) {
            stats.state = SinkState::healthy;
            if (std::exchange(text_failure_reported_, false)) {
                message = "Text logging recovered";
                event = "text_sink_recovered";
            }
        } else if (result != RecordResult::shutdown) {
            const auto now = Clock::now();
            if (stats.state == SinkState::healthy && now >= next_text_failure_report_) {
                next_text_failure_report_ = now + std::chrono::seconds(5);
                text_failure_reported_ = true;
                message = "Text log write failed";
                event = "text_sink_degraded";
            }
            stats.state = SinkState::degraded;
        }
    }
    if (message) {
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

void Logger::write_json_line(const std::string& line) noexcept {
    if (Clock::now() >= drain_deadline_.load()) {
        const std::lock_guard lock(mutex_);
        count_result(sinks_.json, RecordResult::shutdown);
        return;
    }
    // One bounded private backup; the installer ensures the directory is trusted.
    constexpr auto max_bytes = 16 * 1024 * 1024;
    auto result = RecordResult::unwritten;
    try {
        const auto state = file_status(json_fd_);
        if (state.st_size >= max_bytes) {
            const auto& path = *json_directory_;
            const auto backup = path.backup();
            const auto text_fd = stderr_ ? stderr_->fd() : file_fd_;
            const auto check_protected = [this](const struct stat& status) { check_protected_file(status); };
            struct stat named{};
            path.check_location();
            if (::fstatat(path.fd(), path.leaf().c_str(), &named, AT_SYMLINK_NOFOLLOW) != 0 || !same_inode(state, named)) {
                throw std::runtime_error("Connection log was moved or replaced");
            }
            check_private_log(named);
            check_protected(named);
            check_connection_backup(path, text_fd, check_protected);
            if (::renameat(path.fd(), path.leaf().c_str(), path.fd(), backup.c_str()) != 0) {
                throw std::system_error(errno, std::generic_category(), "Cannot rotate connection log");
            }
            auto next = open_connection_log(path, text_fd, check_protected);
            ::close(json_fd_);
            json_fd_ = next.release();
        }
        result = write_record(line, json_fd_);
    } catch (...) { /* Rotation is part of the write attempt. */ }
    const bool failed = result == RecordResult::unwritten || result == RecordResult::partial;
    {
        const std::lock_guard lock(mutex_);
        count_result(sinks_.json, result);
        if (failed) {
            sinks_.json.state = SinkState::unavailable;
            chat::add_saturating(sinks_.json.unavailable_dropped_total, json_pending_.size());
            json_pending_.clear();
            json_dropped_ = 0;
            json_available_.store(false, std::memory_order_relaxed);
        }
    }
    if (failed) {
        ::close(json_fd_);
        json_fd_ = -1;
        report_sink_warning(result == RecordResult::partial ? "Connection JSON sink disabled after a partial record" :
            "Connection JSON sink disabled after I/O error");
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
    if (json_path_.empty()) { return; }
    try {
        const std::lock_guard lock(mutex_);
        if (sinks_.json.state == SinkState::unavailable) {
            chat::add_saturating(sinks_.json.unavailable_dropped_total);
            return;
        }
        if (stopping_) {
            chat::add_saturating(sinks_.json.shutdown_dropped_total);
            return;
        }
        const auto limit = traffic ? max_json_pending - reserved_json_records : max_json_pending;
        if (json_pending_.size() >= limit) {
            chat::add_saturating(json_dropped_);
            chat::add_saturating(sinks_.json.queue_dropped_total);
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
    } catch (...) {
        const std::lock_guard lock(mutex_);
        chat::add_saturating(sinks_.json.format_dropped_total);
    }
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
    if (sinks_.text.state == SinkState::unavailable) {
        chat::add_saturating(sinks_.text.unavailable_dropped_total);
        return;
    }
    if (stopping_) {
        chat::add_saturating(sinks_.text.shutdown_dropped_total);
        return;
    }
    if (pending_.size() >= max_pending_records) {
        chat::add_saturating(queue_dropped_);
        chat::add_saturating(sinks_.text.queue_dropped_total);
        wake_.notify_one();
        return;
    }
    try { pending_.push_back(log_line(severity, message, language_)); }
    catch (...) { chat::add_saturating(sinks_.text.format_dropped_total); }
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
