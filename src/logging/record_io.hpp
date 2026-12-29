#pragma once

#include <cerrno>
#include <chrono>
#include <ctime>
#ifndef _WIN32
#include <poll.h>
#include <string_view>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace dc24h::logging {

using LogClock = std::chrono::steady_clock;
enum class RecordResult : unsigned char { complete, unwritten, partial, shutdown, disconnected };

#ifndef _WIN32
// All supported Linux targets use CLOCK_MONOTONIC for steady_clock.
inline LogClock::time_point io_now() noexcept {
    timespec time{};
    (void)::clock_gettime(CLOCK_MONOTONIC, &time);
    return LogClock::time_point(std::chrono::seconds(time.tv_sec) +
                                std::chrono::duration_cast<LogClock::duration>(std::chrono::nanoseconds(time.tv_nsec)));
}

inline std::ptrdiff_t write_some(int fd, bool socket, std::string_view bytes) noexcept {
    if (socket) { return ::send(fd, bytes.data(), bytes.size(), MSG_DONTWAIT | MSG_NOSIGNAL); }
    return ::write(fd, bytes.data(), bytes.size());
}

// Also used after fork. Keep this free of allocation, locks and stdio.
inline RecordResult write_until(int fd, bool socket, std::string_view bytes,
                                LogClock::time_point deadline, bool poll_writable) noexcept {
    bool started = false;
    while (!bytes.empty() && io_now() < deadline) {
        const auto count = write_some(fd, socket, bytes);
        if (count > 0) {
            started = true;
            bytes.remove_prefix(static_cast<std::size_t>(count));
            continue;
        }
        if (count < 0 && errno == EINTR) { continue; }
        if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) && poll_writable) {
            pollfd ready{fd, POLLOUT, 0};
            const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(deadline - io_now()).count();
            if (remaining > 0) {
                const auto result = ::poll(&ready, 1, static_cast<int>(remaining));
                if ((result > 0 && (ready.revents & POLLOUT) != 0) || (result < 0 && errno == EINTR)) { continue; }
            }
        }
        break;
    }
    if (bytes.empty()) { return RecordResult::complete; }
    return started ? RecordResult::partial : RecordResult::unwritten;
}
#endif

} // namespace dc24h::logging
