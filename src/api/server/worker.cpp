#include "impl.hpp"

namespace dc24h::api {
using namespace server_detail;

void Server::Impl::run(std::stop_token stop) {
    Peers peers;
    peers.reserve(options.max_connections);
    std::vector<pollfd> watches;
    watches.reserve(options.max_connections + 1);
    auto accept_at = Clock::time_point::min();
    auto backoff = poll_interval;
    if (failed.exchange(false)) {
        ++counters.worker_restarts;
        logger.info("Local API worker recovered");
        logger.event_json(JsonCategory::hub, "api_recovered");
    }
    while (!stop.stop_requested()) {
        check_token();
        watches.clear();
        const auto now = Clock::now();
        const bool accepting = now >= accept_at;
        watches.push_back({accepting ? listener.fd() : -1, POLLIN, 0});
        for (const auto& peer : peers) {
            watches.push_back({peer->fd.get(), static_cast<short>(peer->output.empty() ? POLLIN : POLLOUT), 0});
        }
        const auto wait = accepting ? poll_interval : std::min(poll_interval, std::chrono::ceil<std::chrono::milliseconds>(accept_at - now));
        const int ready = ::poll(watches.data(), watches.size(), static_cast<int>(wait.count()));
        if (ready < 0 && errno == EINTR) { continue; }
        if (ready < 0 || (watches.front().revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
            throw std::runtime_error("Local API worker failed");
        }
        if (stop.stop_requested()) { return; }
        for (std::size_t i = peers.size(); i-- > 0;) {
            if (!service(*peers[i], watches[i + 1].revents)) {
                peers.erase(peers.begin() + static_cast<std::ptrdiff_t>(i));
            }
        }
        if ((watches.front().revents & POLLIN) != 0) { accept_peers(peers, accept_at, backoff, stop); }
    }
}

void Server::Impl::supervise(std::stop_token stop) noexcept {
    auto delay = poll_interval;
    while (!stop.stop_requested()) {
        const auto started_at = Clock::now();
        try {
            if (listener.fd() < 0) {
                if (shutdown.stop_requested()) { return; }
                bind_socket();
            }
            run(stop);
            return;
        } catch (...) {
            listener.close();
            if (stop.stop_requested() || shutdown.stop_requested()) { return; }
            ++counters.worker_failures;
            if (!failed.exchange(true)) {
                logger.warning("Local API worker failed");
                logger.event_json(JsonCategory::hub, "api_degraded");
            }
            if (failure) {
                try { failure(); } catch (...) {}
                return;
            }
            if (Clock::now() - started_at >= 10s) { delay = poll_interval; }
            const auto retry_at = Clock::now() + delay;
            while (!stop.stop_requested() && !shutdown.stop_requested() && Clock::now() < retry_at) {
                std::this_thread::sleep_until(std::min(retry_at, Clock::now() + poll_interval));
            }
            delay = std::min(delay * 2, 5000ms);
        }
    }
}

} // namespace dc24h::api
