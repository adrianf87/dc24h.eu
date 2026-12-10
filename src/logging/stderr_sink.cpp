#include "dc24h/logging/stderr_sink.hpp"
#include "dc24h/storage/file.hpp"

#include <atomic>
#include <cerrno>
#include <chrono>
#include <fcntl.h>
#include <future>
#include <pthread.h>
#include <signal.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>

namespace dc24h::logging {
namespace {
std::atomic_flag regular_writer;

void write_regular_diagnostic(std::string_view line) noexcept {
    if (regular_writer.test_and_set()) { return; }
    try {
        storage::FileDescriptor fd(::fcntl(STDERR_FILENO, F_DUPFD_CLOEXEC, 3));
        struct stat state{};
        if (!fd || ::fstat(fd.get(), &state) != 0 || !S_ISREG(state.st_mode)) {
            regular_writer.clear();
            return;
        }
        std::packaged_task<void()> write([file = std::move(fd), bytes = std::string(line)] {
            for (int attempt = 0; attempt < 3; ++attempt) {
                if (::write(file.get(), bytes.data(), bytes.size()) >= 0 || errno != EINTR) { break; }
            }
            regular_writer.clear();
        });
        auto done = write.get_future();
        std::thread(std::move(write)).detach();
        (void)done.wait_for(std::chrono::milliseconds(25));
    } catch (...) {
        regular_writer.clear();
    }
}
} // namespace

void write_diagnostic_to_stderr(std::string_view line) noexcept {
    struct stat state{};
    if (::fstat(STDERR_FILENO, &state) != 0) { return; }
    if (S_ISREG(state.st_mode)) {
        write_regular_diagnostic(line);
        return;
    }
    StderrSink sink(false);
    if (sink.fd() < 0) { return; }
    sigset_t mask{}, previous{}, pending{};
    ::sigemptyset(&mask);
    ::sigaddset(&mask, SIGPIPE);
    if (::pthread_sigmask(SIG_BLOCK, &mask, &previous) != 0) { return; }
    const bool clear_new_sigpipe = ::sigismember(&previous, SIGPIPE) == 0 &&
        ::sigpending(&pending) == 0 && ::sigismember(&pending, SIGPIPE) == 0;
    for (int attempt = 0; attempt < 3; ++attempt) {
        if (sink.write(line) >= 0) { break; }
        if (errno == EPIPE && clear_new_sigpipe) {
            const timespec no_wait{};
            (void)::sigtimedwait(&mask, nullptr, &no_wait);
        }
        if (errno != EINTR) { break; }
    }
    (void)::pthread_sigmask(SIG_SETMASK, &previous, nullptr);
}

StderrSink::StderrSink(bool allow_regular_file) noexcept {
    struct stat status{};
    if (::fstat(STDERR_FILENO, &status) != 0) { return; }
    if (S_ISSOCK(status.st_mode)) {
        fd_ = STDERR_FILENO;
        socket_ = true;
    } else if (S_ISFIFO(status.st_mode) || S_ISCHR(status.st_mode)) {
        // Reopening yields an independent file description. Setting O_NONBLOCK
        // on a dup would also change stderr for the parent and sibling processes.
        fd_ = ::open("/proc/self/fd/2", O_WRONLY | O_NONBLOCK | O_CLOEXEC | O_NOCTTY);
        owned_ = fd_ >= 0;
        if (!owned_) {
            const int flags = ::fcntl(STDERR_FILENO, F_GETFL);
            if (flags >= 0 && (flags & O_NONBLOCK) != 0) { fd_ = STDERR_FILENO; }
        }
    } else if (allow_regular_file && S_ISREG(status.st_mode)) {
        fd_ = STDERR_FILENO;
    }
}

StderrSink::~StderrSink() {
    if (owned_) { ::close(fd_); }
}

std::ptrdiff_t StderrSink::write(std::string_view bytes) const noexcept {
    if (fd_ < 0) { errno = EBADF; return -1; }
    if (socket_) { return ::send(fd_, bytes.data(), bytes.size(), MSG_DONTWAIT | MSG_NOSIGNAL); }
    return ::write(fd_, bytes.data(), bytes.size());
}

} // namespace dc24h::logging
