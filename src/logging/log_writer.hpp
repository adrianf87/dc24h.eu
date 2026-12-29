#pragma once

#include "record_io.hpp"

#ifndef _WIN32
#include "dc24h/storage/file.hpp"
#endif
#include <atomic>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace dc24h::logging {

inline constexpr std::size_t max_log_record_bytes = 64 * 1024;

#ifdef _WIN32
class LogWriter {
public:
    static std::unique_ptr<LogWriter> standard_error();
    LogWriter(const std::string& path, const std::vector<std::string>& protected_paths, bool json);
    ~LogWriter();
    LogWriter(const LogWriter&) = delete;
    LogWriter& operator=(const LogWriter&) = delete;

    [[nodiscard]] RecordResult write(std::string_view record,
        const std::atomic<LogClock::time_point>& shutdown) const noexcept;
    void finish(LogClock::time_point deadline) noexcept;

private:
    struct State;
    struct Worker;
    explicit LogWriter(std::shared_ptr<State> state);
    std::unique_ptr<Worker> worker_;
};
#else
struct ProtectedLogFiles {
    std::vector<std::string> paths;
    std::vector<storage::FileIdentity> identities;

    ProtectedLogFiles(std::vector<std::string> paths, std::optional<storage::FileIdentity> configuration);
    [[nodiscard]] bool permits(const struct stat& status) const noexcept;
};

class LogFile {
public:
    LogFile(const std::string& path, const ProtectedLogFiles& protection, bool json,
            const LogFile* text = nullptr, int other_fd = -1);
    [[nodiscard]] int fd() const noexcept { return file_.get(); }

private:
    friend class LogWriter;
    enum class Error { none, system, directory, changed, type, mode, protected_file, incomplete, collision };
    struct OpenResult {
        storage::FileDescriptor file{};
        Error error{Error::none};
        bool incomplete{};
        int system_error{};
    };

    [[nodiscard]] bool at_location() const noexcept;
    [[nodiscard]] Error check_backup() const noexcept;
    [[nodiscard]] Error check_file(const struct stat& status) const noexcept;
    [[nodiscard]] OpenResult open(bool create_only) const noexcept;
    [[nodiscard]] bool owns_name(int fd, const char* name, struct stat& status) const noexcept;
    [[noreturn]] static void fail(Error error, int system_error = 0);
    // Called in the child. Owns the mapped output descriptor and its rotation state.
    RecordResult append(storage::FileDescriptor& fd, std::string_view record, bool& needs_newline, bool& reopening) const noexcept;

    const ProtectedLogFiles& protection_;
    std::string directory_path_;
    std::string leaf_;
    std::string backup_;
    storage::FileDescriptor directory_;
    storage::FileIdentity directory_identity_{};
    std::optional<storage::FileIdentity> other_output_;
    storage::FileDescriptor file_;
    bool json_{};
    bool incomplete_{};
};

// Each child owns the destination I/O. The hub owns only its IPC endpoint
// and keeps at most one unacknowledged record per sink.
class LogWriter {
public:
    LogWriter(int fd, bool socket, LogFile* file = nullptr);
    ~LogWriter();
    LogWriter(const LogWriter&) = delete;
    LogWriter& operator=(const LogWriter&) = delete;

    [[nodiscard]] RecordResult write(std::string_view record,
        const std::atomic<LogClock::time_point>& shutdown) const noexcept;
    void finish(LogClock::time_point deadline) noexcept;

private:
    [[noreturn]] static void run(int channel, int fd, bool socket, LogFile* file, int fd_limit) noexcept;
    storage::FileDescriptor channel_;
    pid_t pid_{-1};
};
#endif

} // namespace dc24h::logging
