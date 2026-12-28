#include "dc24h/logging/stderr_sink.hpp"
#include "dc24h/storage/file.hpp"
#include "record_io.hpp"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <fcntl.h>
#include <memory>
#include <pthread.h>
#include <semaphore>
#include <signal.h>
#include <string>
#include <sys/stat.h>
#include <thread>

namespace dc24h::logging {
namespace {
constexpr std::chrono::milliseconds diagnostic_budget{25};
constexpr std::chrono::milliseconds diagnostic_worker_budget{100};
std::atomic_flag diagnostic_active;

void write_diagnostic(const StderrSink& sink, std::string_view line, LogClock::time_point deadline) noexcept {
    if (sink.fd() < 0) { return; }
    sigset_t mask{}, previous{}, pending{};
    ::sigemptyset(&mask);
    ::sigaddset(&mask, SIGPIPE);
    if (::pthread_sigmask(SIG_BLOCK, &mask, &previous) != 0) { return; }
    const bool clear_new_sigpipe = ::sigismember(&previous, SIGPIPE) == 0 &&
        ::sigpending(&pending) == 0 && ::sigismember(&pending, SIGPIPE) == 0;
    (void)write_until(sink.fd(), sink.is_socket(), line, deadline, true);
    if (clear_new_sigpipe) {
        const timespec no_wait{};
        while (::sigtimedwait(&mask, nullptr, &no_wait) < 0 && errno == EINTR) {}
    }
    (void)::pthread_sigmask(SIG_SETMASK, &previous, nullptr);
}
} // namespace

void write_diagnostic_to_stderr(std::string_view line) noexcept {
    const auto deadline = LogClock::now() + diagnostic_worker_budget;
    if (diagnostic_active.test_and_set()) { return; }
    try {
        storage::FileDescriptor fd(::fcntl(STDERR_FILENO, F_DUPFD_CLOEXEC, 3));
        if (!fd) { diagnostic_active.clear(); return; }
        const auto done = std::make_shared<std::binary_semaphore>(0);
        std::thread([file = std::move(fd), bytes = std::string(line), deadline, done]() mutable {
            {
                const StderrSink sink(true, file.get());
                // Thread scheduling and sink setup have their own allowance.
                // Retry writes for at most 25 ms within the caller's deadline.
                write_diagnostic(sink, bytes, std::min(deadline, LogClock::now() + diagnostic_budget));
            }
            file = storage::FileDescriptor{};
            diagnostic_active.clear();
            done->release();
        }).detach();
        (void)done->try_acquire_until(deadline);
    } catch (...) {
        diagnostic_active.clear();
    }
}

StderrSink::StderrSink(bool allow_regular_file, int source) noexcept {
    struct stat status{};
    if (::fstat(source, &status) != 0) { return; }
    if (S_ISSOCK(status.st_mode)) {
        fd_ = source;
        socket_ = true;
    } else if (S_ISFIFO(status.st_mode) || S_ISCHR(status.st_mode)) {
        // Reopening yields an independent file description. Setting O_NONBLOCK
        // on a dup would also change stderr for the parent and sibling processes.
        char path[40];
        const auto size = std::snprintf(path, sizeof(path), "/proc/self/fd/%d", source);
        if (size > 0 && static_cast<std::size_t>(size) < sizeof(path)) {
            fd_ = ::open(path, O_WRONLY | O_NONBLOCK | O_CLOEXEC | O_NOCTTY);
        }
        owned_ = fd_ >= 0;
        if (!owned_) {
            const int flags = ::fcntl(source, F_GETFL);
            if (flags >= 0 && (flags & O_NONBLOCK) != 0) { fd_ = source; }
        }
    } else if (allow_regular_file && S_ISREG(status.st_mode)) {
        fd_ = source;
    }
}

StderrSink::~StderrSink() {
    if (owned_) { ::close(fd_); }
}

void StderrSink::write_best_effort(std::string_view bytes) const noexcept {
    write_diagnostic(*this, bytes, LogClock::now() + diagnostic_budget);
}

} // namespace dc24h::logging
