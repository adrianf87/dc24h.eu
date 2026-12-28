#include "impl.hpp"

namespace dc24h::database {
using namespace connection_detail;

int Connection::Impl::events(Operation operation, int wanted) {
    const auto io_timeout = wanted & MYSQL_WAIT_TIMEOUT
        ? Clock::now() + std::chrono::milliseconds(mysql_get_timeout_value_ms(handle))
        : Clock::time_point::max();
    const short events = static_cast<short>((wanted & MYSQL_WAIT_READ ? POLLIN : 0) |
        (wanted & MYSQL_WAIT_WRITE ? POLLOUT : 0) | (wanted & MYSQL_WAIT_EXCEPT ? POLLPRI : 0));
    for (;;) {
        check_progress(operation, true);
        const auto now = Clock::now();
        if (now >= io_timeout) { return MYSQL_WAIT_TIMEOUT; }
        const auto stop_check = options.shutdown.stop_possible() ? now + stop_poll_interval : deadline;
        const auto interval = std::chrono::ceil<std::chrono::milliseconds>(
            std::min({deadline, io_timeout, stop_check}) - now);
        pollfd socket{mysql_get_socket(handle), events, 0};
#ifdef _WIN32
        const auto ready = ::WSAPoll(&socket, 1,
            static_cast<int>(std::max(interval, std::chrono::milliseconds::zero()).count()));
        if (ready == SOCKET_ERROR && WSAGetLastError() != WSAEINTR) { connection_lost(operation, true); }
#else
        const auto ready = ::poll(&socket, 1,
            static_cast<int>(std::max(interval, std::chrono::milliseconds::zero()).count()));
        if (ready < 0 && errno != EINTR) { connection_lost(operation, true); }
#endif
        if (ready <= 0) { continue; }
        check_progress(operation, true);
        if (socket.revents & POLLNVAL) { connection_lost(operation, true); }
        if (socket.revents & (POLLERR | POLLHUP)) {
            return wanted & (MYSQL_WAIT_READ | MYSQL_WAIT_WRITE | MYSQL_WAIT_EXCEPT);
        }
        return (socket.revents & POLLIN ? MYSQL_WAIT_READ : 0) |
            (socket.revents & POLLOUT ? MYSQL_WAIT_WRITE : 0) | (socket.revents & POLLPRI ? MYSQL_WAIT_EXCEPT : 0);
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
