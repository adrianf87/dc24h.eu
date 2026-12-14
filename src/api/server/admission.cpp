#include "impl.hpp"

namespace dc24h::api {
using namespace server_detail;

void Server::Impl::accept_peers(Peers& peers, Clock::time_point& accept_at, std::chrono::milliseconds& backoff, std::stop_token stop) {
    const auto max_pending = std::max(1U, options.max_connections / 2);
    const auto pending_peer = [](const auto& peer) { return !peer->authorized; };
    auto pending = static_cast<unsigned>(std::ranges::count_if(peers, pending_peer));
    for (unsigned attempt = 0; attempt < 16 && !stop.stop_requested(); ++attempt) {
        const auto now = Clock::now();
        if (!admission.available(now)) {
            accept_at = admission.ready_at(now);
            ++counters.rate_pauses;
            return;
        }
        FileDescriptor socket(::accept4(listener.fd(), nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC));
        const auto error = errno;
        if (!socket && (error == EAGAIN || error == EWOULDBLOCK)) { return; }
        (void)admission.admit(now);
        if (!socket) {
            if (error == EINTR || error == ECONNABORTED) { continue; }
            if (error == EMFILE || error == ENFILE || error == ENOBUFS || error == ENOMEM) {
                ++counters.resource_pauses;
                accept_at = now + backoff;
                backoff = std::min(backoff * 2, 1000ms);
                return;
            }
            throw std::runtime_error("Local API worker failed");
        }
        backoff = poll_interval;
        ucred credentials{};
        socklen_t size = sizeof(credentials);
        if (::getsockopt(socket.get(), SOL_SOCKET, SO_PEERCRED, &credentials, &size) != 0 ||
            size != sizeof(credentials) || credentials.uid != ::geteuid()) {
            ++counters.uid_rejected;
            continue;
        }
        if (pending >= max_pending || peers.size() >= options.max_connections) {
            const auto oldest = std::ranges::find_if(peers, pending_peer);
            if (oldest == peers.end()) {
                ++counters.capacity_rejected;
                continue;
            }
            peers.erase(oldest);
            --pending;
            ++counters.pre_auth_evicted;
        }
        peers.push_back(std::make_unique<Peer>(std::move(socket), credentials.pid, handler_time));
        // Give pending peers a read before their slots can be recycled.
        if (++pending == max_pending) { return; }
    }
}

} // namespace dc24h::api
