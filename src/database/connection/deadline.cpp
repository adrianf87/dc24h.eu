#include "impl.hpp"

namespace dc24h::database {
using namespace connection_detail;

int Connection::Impl::events(Operation operation, int wanted) {
    const auto io_timeout = wanted & MYSQL_WAIT_TIMEOUT
        ? Clock::now() + std::chrono::milliseconds(mysql_get_timeout_value_ms(handle))
        : Clock::time_point::max();
#ifndef _WIN32
    const short events = static_cast<short>((wanted & MYSQL_WAIT_READ ? POLLIN : 0) |
        (wanted & MYSQL_WAIT_WRITE ? POLLOUT : 0) | (wanted & MYSQL_WAIT_EXCEPT ? POLLPRI : 0));
#endif
    for (;;) {
        check_progress(operation, true);
        const auto now = Clock::now();
        if (now >= io_timeout) { return MYSQL_WAIT_TIMEOUT; }
        const auto stop_check = options.shutdown.stop_possible() ? now + stop_poll_interval : deadline;
        const auto interval = std::max(std::chrono::ceil<std::chrono::milliseconds>(
            std::min({deadline, io_timeout, stop_check}) - now), std::chrono::milliseconds::zero()).count();
        // A timeout-only continuation has no socket readiness to wait for.
        // Winsock select rejects three empty fd_sets (WSAEINVAL), and an
        // invalid socket must not be added to poll/select on either platform.
        if (!(wanted & (MYSQL_WAIT_READ | MYSQL_WAIT_WRITE | MYSQL_WAIT_EXCEPT))) {
            if (!(wanted & MYSQL_WAIT_TIMEOUT)) { connection_lost(operation, true); }
            std::this_thread::sleep_for(std::chrono::milliseconds(interval));
            continue;
        }
#ifdef _WIN32
        // Connector/C requests MYSQL_WAIT_EXCEPT during nonblocking connect.
        // Winsock select reports failed connects through exceptfds. WSAPoll rejects POLLPRI.
        const auto socket = mysql_get_socket(handle);
        if (socket == INVALID_SOCKET) { connection_lost(operation, true); }
        fd_set read{}, write{}, except{};
        if (wanted & MYSQL_WAIT_READ) { FD_SET(socket, &read); }
        if (wanted & MYSQL_WAIT_WRITE) { FD_SET(socket, &write); }
        if (wanted & MYSQL_WAIT_EXCEPT) { FD_SET(socket, &except); }
        const timeval timeout{static_cast<long>(interval / 1000), static_cast<long>((interval % 1000) * 1000)};
        const auto ready = ::select(0, &read, &write, &except, &timeout);
        if (ready == SOCKET_ERROR && WSAGetLastError() != WSAEINTR) { connection_lost(operation, true); }
        if (ready <= 0) { continue; }
        check_progress(operation, true);
        return (FD_ISSET(socket, &read) ? MYSQL_WAIT_READ : 0) |
            (FD_ISSET(socket, &write) ? MYSQL_WAIT_WRITE : 0) |
            (FD_ISSET(socket, &except) ? MYSQL_WAIT_EXCEPT : 0);
#else
        pollfd socket{mysql_get_socket(handle), events, 0};
        if (socket.fd < 0) { connection_lost(operation, true); }
        const auto ready = ::poll(&socket, 1, static_cast<int>(interval));
        if (ready < 0 && errno != EINTR) { connection_lost(operation, true); }
        if (ready <= 0) { continue; }
        check_progress(operation, true);
        if (socket.revents & POLLNVAL) { connection_lost(operation, true); }
        if (socket.revents & (POLLERR | POLLHUP)) {
            return wanted & (MYSQL_WAIT_READ | MYSQL_WAIT_WRITE | MYSQL_WAIT_EXCEPT);
        }
        return (socket.revents & POLLIN ? MYSQL_WAIT_READ : 0) |
            (socket.revents & POLLOUT ? MYSQL_WAIT_WRITE : 0) | (socket.revents & POLLPRI ? MYSQL_WAIT_EXCEPT : 0);
#endif
    }
}

detail::OperationBudget::OperationBudget(Connection& connection)
    : OperationBudget(*connection.impl_) {}
detail::OperationBudget::OperationBudget(Connection::Impl& impl)
    : deadline_(&impl.deadline) {
    impl.check_owner(Operation::begin);
    previous_ = *deadline_;
    *deadline_ = std::min({previous_, impl.options.deadline, Clock::now() + std::chrono::seconds(impl.options.timeout)});
}
detail::OperationBudget::~OperationBudget() { *deadline_ = previous_; }

} // namespace dc24h::database
