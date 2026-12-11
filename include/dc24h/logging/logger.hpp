#pragma once

#include "dc24h/i18n/messages.hpp"
#include "dc24h/chat/statistics.hpp"
#include "dc24h/storage/file.hpp"

#include <array>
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
#include <pthread.h>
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
inline constexpr char log_backup_suffix[] = ".1";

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
    // Empty means stderr. Otherwise append to a managed, rotating local file.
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

struct SeverityDrops {
    std::uint64_t info{};
    std::uint64_t warning{};
    std::uint64_t error{};
};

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
    // Text only. Included in queue_dropped_total.
    SeverityDrops queue_dropped_by_level;
};

struct SuppressionSnapshot {
    std::uint64_t suppressed_total{};
    std::uint64_t reported_total{};
    // Events represented by summaries lost in delivery or discarded on stop.
    std::uint64_t undelivered_total{};
};

struct SinkSnapshots {
    SinkSnapshot text;
    SinkSnapshot json;
    SuppressionSnapshot connection;
    SuppressionSnapshot security;
    SuppressionSnapshot chat;
};

class LogWriter;
enum class RecordResult : unsigned char;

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
    using Clock = std::chrono::steady_clock;
    enum class RateKind { connection, security, chat, none };
    struct RateBudget {
        Clock::time_point window_end{};
        Clock::time_point report_after{};
        std::size_t emitted{};
        std::uint64_t pending{};
        SuppressionSnapshot stats;
    };
    struct Record {
        std::string line;
        RateKind summary{RateKind::none};
        std::uint64_t suppressed{};
    };
    struct Queue {
        Queue();
        ~Queue();
        Queue(const Queue&) = delete;
        Queue& operator=(const Queue&) = delete;

        void notify_one() noexcept;
        void wait(std::unique_lock<std::mutex>& lock, Clock::time_point deadline) noexcept;

        std::deque<Record> records;
        std::uint64_t overflow{};
        Clock::time_point next_overflow_report{};
        bool busy{};

    private:
        pthread_cond_t wake_{};
    };

    void write(Level severity, std::string_view message) noexcept;
    void write_unlocked(Level severity, std::string_view message) noexcept;
    [[nodiscard]] bool allow_event(RateKind kind, std::size_t limit, Clock::time_point now) noexcept;
    void schedule_reports(Clock::time_point now) noexcept;
    [[nodiscard]] Clock::time_point next_report() const noexcept;
    void resolve_summary(const Record& record, RecordResult result) noexcept;
    [[nodiscard]] Record take_record(Queue& queue, bool json, Clock::time_point now);
    void discard(Queue& queue, bool json, bool shutdown) noexcept;
    void writer_loop(bool json) noexcept;
    void write_output(bool json, const Record& record, RecordResult result) noexcept;
    void report_sink_warning(std::string_view message) noexcept;
    void enqueue_json(std::string_view category, std::string_view event, std::initializer_list<JsonField> fields,
                      const ConnectionDetails* connection, bool traffic) noexcept;

    mutable std::mutex mutex_;
    std::mutex stop_mutex_;
    std::condition_variable drained_;
    Queue text_queue_;
    Queue json_queue_;
    SeverityDrops text_overflow_;
    SinkSnapshot text_status_;
    SinkSnapshot json_status_;
    std::array<RateBudget, static_cast<std::size_t>(RateKind::none)> budgets_{};
    std::unique_ptr<LogWriter> text_output_;
    std::unique_ptr<LogWriter> json_output_;
    const std::uint64_t run_id_;
    std::atomic<bool> json_available_{false};
    std::atomic<Clock::time_point> drain_deadline_{Clock::time_point::max()};
    const Level level_;
    const i18n::Language language_;
    const bool connections_;
    const bool chat_;
    bool uses_stderr_{};
    bool stopping_{};
    Clock::time_point next_text_failure_report_{};
    bool text_failure_reported_{};
    std::jthread text_writer_;
    std::jthread json_writer_;
};

} // namespace dc24h::logging
