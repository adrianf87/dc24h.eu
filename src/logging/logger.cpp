#include "logger/internal.hpp"

namespace dc24h::logging {
using namespace logger_detail;

namespace {
std::atomic<std::uint64_t> next_run_id{1};
} // namespace

Logger::Logger(i18n::Language language) : Logger(Options{Level::info, {}, language}) {}

Logger::Logger(Options options)
    : run_id_(next_run_id.fetch_add(1, std::memory_order_relaxed)),
      level_(options.level), language_(options.language), connections_(options.connections), chat_(options.chat) {
    if (level_ != Level::info && level_ != Level::warning && level_ != Level::error && level_ != Level::off) {
        throw std::invalid_argument("Invalid log level");
    }
#ifdef _WIN32
    uses_stderr_ = options.file_path.empty();
    if (level_ != Level::off) {
        text_output_ = uses_stderr_ ? LogWriter::standard_error() :
            std::make_unique<LogWriter>(options.file_path, options.protected_paths, false);
        text_status_.state = text_output_ ? SinkState::healthy : SinkState::unavailable;
    }
    if (!options.connection_json_path.empty()) {
        json_status_.state = SinkState::unavailable;
        try {
            json_output_ = std::make_unique<LogWriter>(options.connection_json_path, options.protected_paths, true);
            json_status_.state = SinkState::healthy;
            json_available_.store(true, std::memory_order_relaxed);
        } catch (...) { report_sink_warning("Connection JSON sink unavailable at startup"); }
    }
#else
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
#endif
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

} // namespace dc24h::logging
