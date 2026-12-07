#include "dc24h/logging/stderr_sink.hpp"

#include <cerrno>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

namespace dc24h::logging {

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
