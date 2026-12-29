#include "reactor.hpp"

namespace dc24h::network {
using namespace tcp_detail;

void TcpServer::Reactor::remove_listener_watch(std::size_t index) {
    if (::epoll_ctl(epoll.get(), EPOLL_CTL_DEL, listeners[index].get(), nullptr) == -1) {
        system_failure("remove TCP listener watch");
    }
}

std::uint64_t TcpServer::Reactor::pause_listeners(Clock::time_point until, users::AdmissionPause cause) {
    server.listener_state_.store(ListenerState::cooldown);
    for (std::size_t i = 0; i < listener_count; ++i) { remove_listener_watch(i); }
    resume_accepting = until;
    admission_capacity.pause(cause);
    return server.accept_pauses_.fetch_add(1) + 1;
}

void TcpServer::Reactor::pause_accepting(std::string_view reason, int error) {
    const auto cause = error == EMFILE || error == ENFILE
        ? users::AdmissionPause::descriptors : users::AdmissionPause::resources;
    const auto pauses = pause_listeners(Clock::now() + accept_retry_delay, cause);
    server.logger_.event_json(JsonCategory::hub, "listeners_paused", {
        {"reason", reason}, {"socket_error", static_cast<unsigned>(error)}, {"accept_pauses", pauses},
    });
}

void TcpServer::Reactor::rearm_listeners() {
    for (std::size_t i = 0; i < listener_count; ++i) {
        const auto error = add_watch(epoll.get(), listeners[i].get(), i + 1, EPOLLIN);
        if (error == 0) { continue; }
        // Only the prefix from this attempt has been added to epoll.
        for (std::size_t added = i; added != 0; --added) { remove_listener_watch(added - 1); }
        if (!watch_resource_error(error)) {
            throw std::system_error(error, std::generic_category(), "rearm TCP listeners");
        }
        resume_accepting = Clock::now() + accept_retry_delay;
        admission_capacity.pause(users::AdmissionPause::resources);
        server.logger_.event_json(JsonCategory::hub, "listeners_rearm_failed", {{"socket_error", static_cast<unsigned>(error)}});
        return;
    }
    server.listener_state_.store(ListenerState::accepting);
    if (admission_capacity.paused && admission_capacity.paused != users::AdmissionPause::rate) {
        server.logger_.event_json(JsonCategory::hub, "listeners_resumed");
    }
    admission_capacity.paused.reset();
}


void TcpServer::Reactor::accept_ready(const ListenerEvents& listener_events) {
    // Serve established clients first and resume acceptance at the next
    // listener after a budget is exhausted.
    int accepts_remaining = accept_batch;
    const auto first_listener = next_listener;
    for (std::size_t offset = 0; offset < listener_count && accepts_remaining > 0 &&
         !drain_deadline && server.listeners_ready() && processing(); ++offset) {
        const auto index = (first_listener + offset) % listener_count;
        if (listener_events[index] == 0) { continue; }
        if ((listener_events[index] & (EPOLLERR | EPOLLHUP)) != 0) {
            throw std::runtime_error("TCP listener failed");
        }
        // Bound both per-listener and total accept work in this turn.
        for (int batch = 0; batch < 16 && accepts_remaining > 0 && processing(); ++batch) {
            const auto now = Clock::now();
            if (!accept_budget.admit(now)) {
                pause_listeners(std::max(now + accept_throttle_delay, accept_budget.ready_at(now)), users::AdmissionPause::rate);
                server.accept_rate_pauses_.fetch_add(1);
                warn_once(Warning::accept_rate, "Network admission attempt rate reached; listeners temporarily paused");
                break;
            }
            --accepts_remaining;
            next_listener = (index + 1) % listener_count;
            sockaddr_storage remote{};
            socklen_t remote_size = sizeof(remote);
            Fd client(::accept4(listeners[index].get(),
                                reinterpret_cast<sockaddr*>(&remote), &remote_size,
                                SOCK_NONBLOCK | SOCK_CLOEXEC));
            if (client.get() == -1) {
                const int error = errno;
                if (error == EAGAIN || error == EWOULDBLOCK) { break; }
                if (error == EINTR || error == ECONNABORTED || error == EPROTO ||
                    error == ENETDOWN || error == ENOPROTOOPT || error == EHOSTDOWN ||
                    error == ENONET || error == EHOSTUNREACH || error == EOPNOTSUPP ||
                    error == ENETUNREACH) { continue; }
                if (error == EMFILE || error == ENFILE || error == ENOBUFS || error == ENOMEM) {
                    server.logger_.error("TCP accept resource limit; retrying in one second");
                    pause_accepting("accept_resource_limit", error);
                    break;
                }
                throw std::system_error(error, std::generic_category(), "accept4");
            }
            admit_client(client, remote, secure_listeners[index]);
            if (!server.listeners_ready()) { break; }
        }
    }
}

} // namespace dc24h::network
