#include "reactor.hpp"

#include <sys/resource.h>

namespace dc24h::network {
using namespace tcp_detail;

std::optional<hublist::Statistics> TcpServer::hublist_statistics(
    const std::shared_ptr<const hublist::Settings>& settings) const {
    const std::lock_guard lock(hublist_mu_);
    return sampled_hublist_ == settings ? std::optional(hublist_statistics_) : std::nullopt;
}

void TcpServer::note_ban_refresh(bool success) noexcept {
    const std::lock_guard lock(snapshot_mu_);
    auto& counter = success ? ban_reads_ : ban_failures_;
    if (counter != std::numeric_limits<std::uint64_t>::max()) { ++counter; }
    if (success) { ban_last_success_ = bans::Directory::now(); }
    ban_degraded_ = !success;
}

Statistics TcpServer::statistics() const noexcept {
    Statistics result;
    {
        const std::lock_guard lock(snapshot_mu_);
        result = published_statistics_;
        result.ban_refresh.degraded = ban_degraded_;
        result.ban_refresh.reads = ban_reads_;
        result.ban_refresh.failures = ban_failures_;
        result.ban_refresh.last_success_at = ban_last_success_;
    }
    result.ban_refresh.enabled = bool(options_.bans);
    const auto listener_state = listener_state_.load();
    result.listeners_started = listener_state != ListenerState::inactive && !stop_.stop_requested();
    result.accepting = result.listeners_started && listener_state == ListenerState::accepting;
    result.accept_cooldown = result.listeners_started && listener_state == ListenerState::cooldown;
    result.connection_capacity_available = result.active < std::min(options_.max_connections, options_.users.max_sessions);
    return result;
}

users::PresenceDirectory TcpServer::presence() const {
    const std::lock_guard lock(snapshot_mu_);
    return presence_;
}

void TcpServer::Reactor::publish_statistics(std::optional<Clock::time_point> work_started, bool wait_for_readers) noexcept {
    const auto now = Clock::now();
    if (now >= next_descriptor_sample) {
        rlimit limit{};
        if (::getrlimit(RLIMIT_NOFILE, &limit) == 0) {
            admission_capacity.descriptor_limit = limit.rlim_cur == RLIM_INFINITY
                ? std::nullopt : std::optional{static_cast<std::uint64_t>(limit.rlim_cur)};
        }
        next_descriptor_sample = now + std::chrono::seconds(1);
    }

    totals.active = connections.size();
    const auto sessions = login.sessions().statistics();
    totals.online_users = sessions.online();
    totals.peak_online_users = sessions.peak_online;
    totals.successful_logins = sessions.successful_logins;
    totals.sessions_accepted = sessions.sessions.accepted;
    totals.sessions_negotiating = sessions.sessions.negotiating;
    totals.sessions_identified = sessions.sessions.identified;
    totals.sessions_ready = totals.online_users;
    totals.sessions_closing = sessions.sessions.closing;
    totals.sessions_closed = sessions.sessions.closed;
    totals.sessions_created = sessions.created_sessions;
    totals.sessions_completed = sessions.completed_sessions;
    totals.login_samples = sessions.login_samples;
    totals.login_last_ms = sessions.login_last_ms;
    totals.login_max_ms = sessions.login_max_ms;
    totals.chat = login.chat_statistics();
    totals.chat_settings = login.chat_settings();
    totals.search = login.search_statistics();
    totals.transfers = login.transfer_statistics();
    totals.kick = login.kick_statistics();
    totals.mute = login.mute_statistics();
    totals.transport_security.tracked_ips = peer_limiter.tracked_peers();
    totals.transport_security.tracked_ipv6_64 = peer_limiter.tracked_ipv6_64();
    totals.transport_security.tracked_ipv6_48 = peer_limiter.tracked_ipv6_48();
    totals.user_capacity_status = login.capacity_status(now, peer_limiter, !server.options_.tls_listeners.empty());
    totals.user_capacity_status->admission = admission_capacity;

    const auto revision = login.sessions().presence_revision();
    std::optional<users::PresenceDirectory> directory;
    if (revision != published_presence_revision) { login.sessions().export_presence(directory.emplace()); }

    const auto observed_at = Clock::now();
    totals.observed_at = observed_at;
    totals.observed_unix_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    if (work_started) {
        const auto elapsed = std::max(Clock::duration::zero(), observed_at - *work_started);
        totals.reactor_last_ms = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count());
        totals.reactor_max_ms = std::max(totals.reactor_max_ms, totals.reactor_last_ms);
        if (totals.reactor_samples != std::numeric_limits<std::uint64_t>::max()) { ++totals.reactor_samples; }
    }

    // A busy reader leaves the previous complete observation in place. The
    // regular reactor path never waits for the API worker.
    std::unique_lock lock(server.snapshot_mu_, std::defer_lock);
    if (wait_for_readers) { lock.lock(); }
    else if (!lock.try_lock()) { return; }
    server.published_statistics_ = totals;
    if (directory) {
        server.presence_ = *directory;
        published_presence_revision = revision;
    }
}

} // namespace dc24h::network
