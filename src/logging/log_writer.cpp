#include "log_writer.hpp"
#include "dc24h/logging/logger.hpp"
#include "dc24h/text/configuration_text.hpp"

#include <algorithm>
#include <climits>
#include <fcntl.h>
#include <filesystem>
#include <signal.h>
#include <stdexcept>
#include <sys/file.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <system_error>
#include <thread>

namespace dc24h::logging {
namespace {
constexpr auto file_limit = 16 * 1024 * 1024;
constexpr std::chrono::milliseconds record_budget{250};
constexpr std::chrono::milliseconds shutdown_poll{20};
constexpr int worker_channel = 3;
constexpr int worker_directory = 4;
constexpr int first_unused_fd = 5;
std::atomic<unsigned> late_reaps{};

std::optional<storage::FileIdentity> inode_of(int fd) noexcept {
    struct stat status{};
    if (fd < 0 || ::fstat(fd, &status) != 0) { return std::nullopt; }
    return storage::identity(status);
}

bool child_running(pid_t pid) noexcept {
    pid_t result;
    do { result = ::waitpid(pid, nullptr, WNOHANG); } while (result < 0 && errno == EINTR);
    return result == 0;
}

void close_worker_descriptors(int fd_limit) noexcept {
#ifdef SYS_close_range
    // Older glibc headers lack close_range even when the kernel supports it.
    if (::syscall(SYS_close_range, static_cast<unsigned int>(first_unused_fd), UINT_MAX, 0U) == 0) {
        return;
    }
#endif
    for (int fd = first_unused_fd; fd < fd_limit; ++fd) {
        ::close(fd);
    }
}
} // namespace

ProtectedLogFiles::ProtectedLogFiles(std::vector<std::string> values,
                                     std::optional<storage::FileIdentity> configuration)
    : paths(std::move(values)) {
    if (configuration) { identities.push_back(*configuration); }
    for (const auto& path : paths) {
        const storage::FileDescriptor fd(::open(path.c_str(), O_PATH | O_CLOEXEC));
        if (!fd && (errno == ENOENT || errno == ENOTDIR)) { continue; }
        const auto identity = inode_of(fd.get());
        if (!identity) { throw std::runtime_error("Cannot inspect protected log path"); }
        identities.push_back(*identity);
    }
}

bool ProtectedLogFiles::permits(const struct stat& status) const noexcept {
    const auto identity = storage::identity(status);
    if (std::ranges::find(identities, identity) != identities.end()) { return false; }
    for (const auto& path : paths) {
        struct stat current{};
        if (::stat(path.c_str(), &current) == 0) {
            if (storage::identity(current) == identity) { return false; }
        } else if (errno != ENOENT && errno != ENOTDIR) { return false; }
    }
    return true;
}

LogFile::LogFile(const std::string& path, const ProtectedLogFiles& protection, bool json,
                 const LogFile* text, int other_fd)
    : protection_(protection), other_output_(inode_of(other_fd)), json_(json) {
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
    if (leaf_.empty() || leaf_ == "." || leaf_ == "..") { throw std::invalid_argument("Configuration path must name a file"); }
    backup_ = leaf_ + log_backup_suffix;
    directory_path_ = absolute.parent_path().string();
    directory_ = storage::FileDescriptor(::open(directory_path_.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
    if (!directory_) { fail(Error::system, errno); }
    const auto identity = inode_of(directory_.get());
    if (!identity) { fail(Error::system, errno); }
    directory_identity_ = *identity;
    if (text && text->directory_identity_ == directory_identity_ &&
        (leaf_ == text->leaf_ || leaf_ == text->backup_ || backup_ == text->leaf_)) {
        fail(Error::collision);
    }
    const auto backup_status = check_backup();
    if (backup_status != Error::none) { fail(backup_status, errno); }
    auto result = open(false);
    if (!result.file) { fail(result.error, result.system_error); }
    incomplete_ = result.incomplete;
    file_ = std::move(result.file);
    // Managed paths already have distinct names and forbid hard links.
    // Their old inode numbers can be reused after rotation.
    if (text) { other_output_.reset(); }
}

void LogFile::fail(Error error, int system_error) {
    switch (error) {
    case Error::directory: throw std::runtime_error("Configured log directory changed");
    case Error::changed: throw std::runtime_error("Configured log file changed while opening");
    case Error::type: throw std::runtime_error("Configured log destination must be a regular file with one link");
    case Error::mode: throw std::runtime_error("Configured log file must be private");
    case Error::protected_file: throw std::runtime_error("Log file cannot target configuration or credential files");
    case Error::incomplete: throw std::runtime_error("Connection log ends in an incomplete record");
    case Error::collision: throw std::runtime_error("Text log, connection log and their backups require separate paths");
    case Error::none:
    case Error::system: throw std::system_error(system_error, std::generic_category(), "Cannot open configured log file");
    }
    std::terminate();
}

bool LogFile::at_location() const noexcept {
    struct stat status{};
    return ::stat(directory_path_.c_str(), &status) == 0 && storage::identity(status) == directory_identity_;
}

LogFile::Error LogFile::check_file(const struct stat& status) const noexcept {
    if (!S_ISREG(status.st_mode) || status.st_nlink != 1) { return Error::type; }
    if (status.st_uid != ::geteuid() || (status.st_mode & 07777) != 0600) { return Error::mode; }
    if (storage::identity(status) == other_output_) { return Error::collision; }
    if (!protection_.permits(status)) { return Error::protected_file; }
    return Error::none;
}

LogFile::Error LogFile::check_backup() const noexcept {
    if (!at_location()) { return Error::directory; }
    struct stat status{};
    if (::fstatat(directory_.get(), backup_.c_str(), &status, AT_SYMLINK_NOFOLLOW) == 0) {
        return check_file(status);
    }
    return errno == ENOENT ? Error::none : Error::system;
}

LogFile::OpenResult LogFile::open(bool create_only) const noexcept {
    if (!at_location()) { return {.error = Error::directory}; }
    constexpr int flags = O_RDWR | O_APPEND | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY;
    const int directory = directory_.get();
    const auto name = leaf_.c_str();
    storage::FileDescriptor fd(::openat(directory, name, flags | O_CREAT | O_EXCL, 0600));
    const bool created = static_cast<bool>(fd);
    struct stat named{};
    if (!fd && errno == EEXIST && !create_only) {
        if (::fstatat(directory, name, &named, AT_SYMLINK_NOFOLLOW) != 0) {
            return {.error = Error::system, .system_error = errno};
        }
        const auto error = check_file(named);
        if (error != Error::none) { return {.error = error}; }
        fd = storage::FileDescriptor(::openat(directory, name, flags));
    }
    if (!fd) { return {.error = Error::system, .system_error = errno}; }
    struct stat status{};
    if (!owns_name(fd.get(), name, status) ||
        (!created && storage::identity(named) != storage::identity(status))) { return {.error = Error::changed}; }
    if (::flock(fd.get(), LOCK_EX | LOCK_NB) != 0) { return {.error = Error::system, .system_error = errno}; }
    const auto abandon = [&](Error error) {
        const auto system_error = errno;
        struct stat unused{};
        if (created && owns_name(fd.get(), name, unused)) { (void)::unlinkat(directory, name, 0); }
        return OpenResult{.error = error, .system_error = system_error};
    };
    if (created && ::fchmod(fd.get(), 0600) != 0) { return abandon(Error::mode); }
    if (!owns_name(fd.get(), name, status)) { return abandon(Error::changed); }
    const auto error = check_file(status);
    if (error != Error::none) { return abandon(error); }
    bool incomplete = false;
    if (status.st_size > 0) {
        char last{};
        ssize_t count;
        do { count = ::pread(fd.get(), &last, 1, status.st_size - 1); } while (count < 0 && errno == EINTR);
        if (count != 1) { return abandon(Error::system); }
        incomplete = last != '\n';
        if (incomplete && json_) { return abandon(Error::incomplete); }
    }
    return {std::move(fd), Error::none, incomplete};
}

bool LogFile::owns_name(int fd, const char* name, struct stat& status) const noexcept {
    struct stat named{};
    return at_location() && ::fstat(fd, &status) == 0 &&
        ::fstatat(directory_.get(), name, &named, AT_SYMLINK_NOFOLLOW) == 0 &&
        storage::identity(status) == storage::identity(named);
}

RecordResult LogFile::append(storage::FileDescriptor& fd, std::string_view record, bool& needs_newline, bool& reopening) const noexcept {
    struct stat status{};
    if (!reopening) {
        if (!owns_name(fd.get(), leaf_.c_str(), status) || !S_ISREG(status.st_mode) || status.st_nlink != 1 ||
            status.st_uid != ::geteuid() || (status.st_mode & 07777) != 0600) {
            return RecordResult::unwritten;
        }
        const auto bytes = static_cast<off_t>(record.size()) + (needs_newline ? 1 : 0);
        if (status.st_size > file_limit - bytes) {
            if (check_file(status) != Error::none || check_backup() != Error::none ||
                ::renameat(directory_.get(), leaf_.c_str(), directory_.get(), backup_.c_str()) != 0) {
                return RecordResult::unwritten;
            }
            reopening = true;
        }
    }
    if (reopening) {
        // If creation failed after rename (e.g. ENOSPC), retain the old file
        // as the backup and retry only if it still belongs to this writer.
        if (!owns_name(fd.get(), backup_.c_str(), status) || check_file(status) != Error::none) { return RecordResult::unwritten; }
        auto next = open(true);
        if (!next.file) { return RecordResult::unwritten; }
        fd = std::move(next.file);
        reopening = needs_newline = false;
    }
    const auto deadline = io_now() + record_budget;
    if (needs_newline && write_until(fd.get(), false, "\n", deadline, false) != RecordResult::complete) {
        return RecordResult::unwritten;
    }
    const auto result = write_until(fd.get(), false, record, deadline, false);
    needs_newline = result == RecordResult::partial;
    return result;
}

LogWriter::LogWriter(int fd, bool socket, LogFile* file) {
    // Limit accumulation across in-process restarts if the kernel refuses
    // to finish killing earlier writers.
    if (late_reaps.load() >= 8) { throw std::runtime_error("Cannot start log writer"); }
    int pair[2]{};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) != 0) {
        throw std::system_error(errno, std::generic_category(), "Cannot start log writer");
    }
    channel_ = storage::FileDescriptor(pair[0]);
    const storage::FileDescriptor child(pair[1]);
    const auto maximum = ::sysconf(_SC_OPEN_MAX);
    const auto fd_limit = maximum > 0 && maximum <= INT_MAX ? static_cast<int>(maximum) : 1024;
    const auto parent = ::getpid();
    const bool forked_by_main = ::gettid() == parent;
    pid_ = ::fork();
    if (pid_ == 0) {
        // Linux ties this signal to the creating thread. Only arm it when
        // that thread is the hub's main thread, which owns its loggers.
        if (forked_by_main) {
            (void)::prctl(PR_SET_PDEATHSIG, SIGKILL, 0L, 0L, 0L);
            if (::getppid() != parent) { ::_exit(1); }
        }
        run(child.get(), fd, socket, file, fd_limit);
    }
    if (pid_ < 0) { throw std::system_error(errno, std::generic_category(), "Cannot start log writer"); }
}

[[noreturn]] void LogWriter::run(int channel, int fd, bool socket, LogFile* file, int fd_limit) noexcept {
    // Only async-signal-safe operations and Linux syscall wrappers from here
    // to _exit. The child never runs C++ destruction or touches parent IPC state.
    const int channel_copy = ::fcntl(channel, F_DUPFD_CLOEXEC, first_unused_fd);
    const int output_copy = ::fcntl(fd, F_DUPFD_CLOEXEC, first_unused_fd);
    const int dir_copy = file ? ::fcntl(file->directory_.get(), F_DUPFD_CLOEXEC, first_unused_fd) : -1;
    if (channel_copy < 0 || output_copy < 0 || (file && dir_copy < 0) ||
        ::dup2(channel_copy, worker_channel) < 0 || ::dup2(output_copy, STDERR_FILENO) < 0 ||
        (file && ::dup2(dir_copy, worker_directory) < 0)) { ::_exit(1); }
    if (file) {
        (void)file->directory_.release();
        file->directory_ = storage::FileDescriptor(worker_directory);
    } else { ::close(worker_directory); }
    ::close(STDIN_FILENO);
    ::close(STDOUT_FILENO);
    close_worker_descriptors(fd_limit);
    struct sigaction action{};
    action.sa_handler = SIG_IGN;
    ::sigemptyset(&action.sa_mask);
    if (::sigaction(SIGPIPE, &action, nullptr) != 0) { ::_exit(1); }

    char buffer[max_log_record_bytes];
    storage::FileDescriptor output(STDERR_FILENO);
    bool needs_newline = file && file->incomplete_;
    bool reopening = false;
    for (;;) {
        const auto count = ::recv(worker_channel, buffer, sizeof(buffer), MSG_TRUNC);
        if (count < 0 && errno == EINTR) { continue; }
        if (count <= 0 || static_cast<std::size_t>(count) > sizeof(buffer)) { ::_exit(count == 0 ? 0 : 1); }
        const std::string_view record(buffer, static_cast<std::size_t>(count));
        auto result = RecordResult::unwritten;
        if (file) { result = file->append(output, record, needs_newline, reopening); }
        else {
            const auto deadline = io_now() + record_budget;
            if (!needs_newline || write_until(output.get(), socket, "\n", deadline, true) == RecordResult::complete) {
                result = write_until(output.get(), socket, record, deadline, true);
                needs_newline = result == RecordResult::partial;
            }
        }
        ssize_t sent;
        do { sent = ::send(worker_channel, &result, sizeof(result), MSG_NOSIGNAL); } while (sent < 0 && errno == EINTR);
        if (sent != sizeof(result)) { ::_exit(1); }
    }
}

RecordResult LogWriter::write(std::string_view record,
                              const std::atomic<LogClock::time_point>& shutdown) const noexcept {
    bool sent = false;
    while (LogClock::now() < shutdown.load()) {
        const int channel = channel_.get();
        if (!sent) {
            const auto count = ::send(channel, record.data(), record.size(), MSG_DONTWAIT | MSG_NOSIGNAL);
            if (count == static_cast<ssize_t>(record.size())) { sent = true; }
            else if (count >= 0 || (errno != EINTR && errno != EAGAIN)) { return RecordResult::disconnected; }
        }
        if (sent) {
            RecordResult result{};
            const auto count = ::recv(channel, &result, sizeof(result), MSG_DONTWAIT | MSG_TRUNC);
            if (count == sizeof(result) && result <= RecordResult::partial) { return result; }
            if (count >= 0 || (errno != EINTR && errno != EAGAIN)) { return RecordResult::disconnected; }
        }
        pollfd ready{channel, static_cast<short>(sent ? POLLIN : POLLOUT), 0};
        const auto remaining = std::min(shutdown_poll, std::chrono::ceil<std::chrono::milliseconds>(shutdown.load() - LogClock::now()));
        if (remaining.count() > 0 && ::poll(&ready, 1, static_cast<int>(remaining.count())) < 0 && errno != EINTR) {
            return RecordResult::disconnected;
        }
    }
    return RecordResult::shutdown;
}

LogWriter::~LogWriter() { finish(LogClock::now()); }

void LogWriter::finish(LogClock::time_point deadline) noexcept {
    if (pid_ < 0) { return; }
    channel_ = storage::FileDescriptor{};
    const auto child = std::exchange(pid_, -1);
    while (child_running(child)) {
        if (LogClock::now() >= deadline) {
            (void)::kill(child, SIGKILL);
            if (child_running(child)) {
                // waitpid can be deferred indefinitely by uninterruptible I/O.
                // This reaper owns only the PID and never accesses the logger.
                ++late_reaps;
                try {
                    std::thread([child] {
                        while (::waitpid(child, nullptr, 0) < 0 && errno == EINTR) {}
                        --late_reaps;
                    }).detach();
                } catch (...) { /* The system supervisor can reap after the hub exits. */ }
            }
            return;
        }
        std::this_thread::sleep_until(std::min(deadline, LogClock::now() + std::chrono::milliseconds(2)));
    }
}

} // namespace dc24h::logging
