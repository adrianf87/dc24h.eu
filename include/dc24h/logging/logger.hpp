#pragma once

#include "dc24h/i18n/messages.hpp"
#include "dc24h/chat/statistics.hpp"
#include "dc24h/logging/stderr_sink.hpp"
#include "dc24h/storage/file.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <initializer_list>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <variant>
#include <vector>

namespace dc24h::logging {

enum class Level { info, warning, error, off };
enum class JsonCategory { hub, adc, admin, api };
// The caller supplies localized text formed from trusted diagnostics.
void report_diagnostic(std::string_view message, bool warning = false) noexcept;
inline constexpr char connection_log_backup_suffix[] = ".1";

struct JsonField {
    std::string_view name;
    std::variant<std::string_view, std::uint64_t> value;

    JsonField(std::string_view key, std::string_view text) noexcept : name(key), value(text) {}
    JsonField(std::string_view key, std::uint64_t number) noexcept : name(key), value(number) {}
};

// Fixed internal lifecycle values only: no payloads, nicknames or peer addresses.
enum class ConnectionEvent {
    accepted, peer_closed, tls_ready, tls_handshake_failed, tls_closed,
    tls_read_error, tcp_read_error, socket_error, idle_timeout, handshake_timeout, shutdown, security_quota, partial_frame_timeout,
    login_ready, login_rejected, login_timeout, output_timeout, output_limit, write_error,
    peer_status, close_timeout, negotiation_limit, identity_limit, authentication_revoked, authentication_limit, kicked, banned,
    pinger_complete, adc_parser_allocation
};
[[nodiscard]] std::string_view connection_event_name(ConnectionEvent event) noexcept;
struct Options {
    Level level{Level::info};
    // Empty means stderr. Otherwise append to a local regular file.
    std::string file_path;
    i18n::Language language{i18n::Language::us};
    bool connections{false};
    bool chat{false};
    // Managed private JSON Lines sink for hub diagnostics, independent of journal severity.
    std::string connection_json_path{};
    std::vector<std::string> protected_paths{};
    std::optional<storage::FileIdentity> configuration_identity{};
};

struct ConnectionDetails {
    std::uint64_t id{};
    bool secure{};
    std::string_view peer_ip{}, local_endpoint{}, sid{}, nickname{}, role{}, client{}, client_version{};
    unsigned peer_port{}, adc_status{};
    bool tls_ready{}, login_ready{}, tls_close_notify_sent{}, tls_close_notify_received{};
    std::string_view tls_state{}, tls_version{}, tls_cipher{}, tls_timeout_stage{};
    std::string_view tls_error_kind{};
    int tls_error{};
    unsigned long tls_reason{};
    std::uint64_t duration_ms{}, received_bytes{}, sent_bytes{}, invalid_frames{};
    std::uint64_t transport_received_bytes{}, transport_sent_bytes{}, tls_handshake_calls{};
    std::string_view adc_state{}, terminal_cause{};
    std::uint64_t account_id{}, received_frames{}, sent_frames{}, keepalives{};
    int socket_error{};
};

enum class SinkState { disabled, healthy, degraded, unavailable };

struct SinkSnapshot {
    SinkState state{SinkState::disabled};
    std::uint64_t written_total{};
    std::uint64_t queue_dropped_total{};
    std::uint64_t format_dropped_total{};
    std::uint64_t write_failed_total{};
    // Included in write_failed_total.
    std::uint64_t partial_records_total{};
    std::uint64_t unavailable_dropped_total{};
    std::uint64_t shutdown_dropped_total{};
};

struct SinkSnapshots {
    SinkSnapshot text;
    SinkSnapshot json;
};

class LogDirectory;

// Bounded, asynchronous best-effort UTC logger. A new file is mode 0600.
// An existing file must already be mode 0600, owned by this user, with one link.
// The caller must keep the log directory trusted and join users before destruction.
class Logger final {
public:
    explicit Logger(Options options = {});
    explicit Logger(i18n::Language language);
    ~Logger();
    Logger(const Logger&) = delete;
    Logger& operator=(const Logger&) = delete;

    void info(std::string_view message) noexcept;
    void warning(std::string_view message) noexcept;
    void error(std::string_view message) noexcept;
    // Explicit blocking drain for controlled tests/operator shutdown only;
    // never call from the network reactor or a request handler.
    void flush();
    // Called by the owning thread after stopping producers. The final
    // accounting remains available through sink_snapshot().
    void stop() noexcept;
    [[nodiscard]] SinkSnapshots sink_snapshot() const;
    [[nodiscard]] bool uses_stderr() const noexcept;
    // At most 64 emitted lifecycle events per one-second steady-clock window.
    void connection(ConnectionEvent event, std::uint64_t id, bool secure) noexcept;
    // Independent budget: at most 32 fixed chat outcome records per second.
    void chat_event(chat::Event event) noexcept;
    // Fixed event/reason keys only; never protocol payloads or credentials.
    void connection_json(std::string_view event, const ConnectionDetails& details) noexcept;
    // Event and field names come from the program. Copy bounded metadata before returning.
    void event_json(JsonCategory category, std::string_view event, std::initializer_list<JsonField> fields = {}) noexcept;
    [[nodiscard]] bool connection_json_enabled() const noexcept { return json_available_.load(std::memory_order_relaxed); }
    [[nodiscard]] bool connection_enabled() const noexcept {
        return connections_ && level_ == Level::info;
    }

private:
    enum class RecordResult { complete, unwritten, partial, shutdown };
    void write(const char* level, std::string_view message) noexcept;
    void write_unlocked(const char* severity, std::string_view message);
    void report_suppressed_unlocked();
    void report_chat_suppressed_unlocked();
    void report_security_suppressed_unlocked();
    void record_security_unlocked(std::string_view action);
    void writer_loop() noexcept;
    [[nodiscard]] RecordResult write_record(std::string_view line, int fd, const StderrSink* stderr = nullptr) const noexcept;
    static void count_result(SinkSnapshot& snapshot, RecordResult result) noexcept;
    void write_text_line(std::string_view line) noexcept;
    void check_protected_file(const struct stat& status) const;
    void report_sink_warning(std::string_view message) noexcept;
    void enqueue_json(std::string_view category, std::string_view event, std::initializer_list<JsonField> fields,
                      const ConnectionDetails* connection, bool traffic) noexcept;
    mutable std::mutex mutex_;
    std::condition_variable wake_;
    std::condition_variable drained_;
    std::deque<std::string> pending_;
    std::deque<std::string> json_pending_;
    SinkSnapshots sinks_;
    std::uint64_t json_dropped_{};
    const std::string json_path_;
    const std::vector<std::string> protected_paths_;
    std::vector<storage::FileIdentity> protected_files_;
    std::unique_ptr<LogDirectory> json_directory_;
    const std::uint64_t run_id_;
    std::atomic<bool> json_available_{false};
    int json_fd_{-1};
    void write_json_line(const std::string& line) noexcept;
    std::jthread writer_;
    std::atomic<std::chrono::steady_clock::time_point> drain_deadline_{std::chrono::steady_clock::time_point::max()};
    std::uint64_t queue_dropped_{};
    bool stopping_{};
    bool writing_{};
    Level level_;
    i18n::Language language_;
    int file_fd_{-1};
    std::optional<StderrSink> stderr_;
    std::chrono::steady_clock::time_point next_text_failure_report_{};
    bool text_failure_reported_{};
    bool text_needs_newline_{};
    bool connections_;
    bool chat_;
    std::chrono::steady_clock::time_point chat_window_{};
    bool chat_window_started_{false};
    std::size_t chat_emitted_{};
    std::uint64_t chat_suppressed_{};
    std::chrono::steady_clock::time_point connection_window_{};
    bool window_started_{false};
    std::size_t connection_emitted_{0};
    std::uint64_t connection_suppressed_{0};
    std::chrono::steady_clock::time_point security_window_{};
    bool security_window_started_{false};
    std::size_t security_emitted_{0};
    std::uint64_t security_suppressed_{0};
};

} // namespace dc24h::logging
