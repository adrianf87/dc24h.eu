#include "internal.hpp"

namespace dc24h::network {
using namespace tcp_detail;

std::optional<hublist::Statistics> TcpServer::hublist_statistics(
    const std::shared_ptr<const hublist::Settings>& settings) const {
    const std::lock_guard lock(hublist_mu_);
    return sampled_hublist_ == settings ? std::optional(hublist_statistics_) : std::nullopt;
}

void TcpServer::note_ban_refresh(bool success) noexcept {
    auto& counter=success?ban_reads_:ban_failures_;
    if(counter.load()!=std::numeric_limits<std::uint64_t>::max()){counter.fetch_add(1);}
    if(success){ban_last_success_.store(bans::Directory::now());}
    ban_degraded_.store(!success);
}

Statistics TcpServer::statistics() const noexcept {
    // Sample each live gauge before its historical totals and peak. The
    // reactor publishes those historical values before raising the gauge.
    const auto observed = observed_unix_ms_.load(std::memory_order_acquire);
    Statistics result{active_.load(), accepted_.load(), rejected_.load(), received_bytes_.load(),
            adc_frames_.load(), adc_unknown_.load(), adc_invalid_.load(), adc_keepalives_.load(),
            adcs_handshakes_.load(), adcs_incomplete_.load(),
            security_rejected_.load(), security_closed_.load(), closed_.load(), sent_bytes_.load(),
            peak_connections_.load(), online_users_.load(), peak_online_users_.load(), successful_logins_.load()};
    result.sessions_accepted = sessions_accepted_.load();
    result.sessions_negotiating = sessions_negotiating_.load();
    result.sessions_identified = sessions_identified_.load();
    result.sessions_ready = result.online_users;
    result.sessions_closing = sessions_closing_.load();
    result.sessions_closed = sessions_closed_.load();
    result.sessions_created = sessions_created_.load();
    result.sessions_completed = sessions_completed_.load();
    result.login_samples = login_samples_.load();
    result.login_last_ms = login_last_ms_.load();
    result.login_max_ms = login_max_ms_.load();
    result.reactor_samples = reactor_samples_.load();
    result.reactor_last_ms = reactor_last_ms_.load();
    result.reactor_max_ms = reactor_max_ms_.load();
    for (std::size_t i = 0; i < chat_statistics_.size(); ++i) { result.chat.values[i] = chat_statistics_[i].load(); }
    for(std::size_t i=0;i<search_statistics_.size();++i){result.search.values[i]=search_statistics_[i].load();}
    result.search.tracked_searches=tracked_searches_.load();
    for(std::size_t i=0;i<transfer_statistics_.size();++i){result.transfers.values[i]=transfer_statistics_[i].load();}
    for(std::size_t i=0;i<kick_statistics_.size();++i){result.kick.values[i]=kick_statistics_[i].load();}
    for(std::size_t i=0;i<mute_statistics_.size();++i){result.mute.values[i]=mute_statistics_[i].load();}
    result.ban_refresh={bool(options_.bans),ban_degraded_.load(),ban_reads_.load(),ban_failures_.load(),ban_applied_.load(),ban_closed_.load(),ban_last_success_.load()};
    const auto listener_state = listener_state_.load();
    result.listeners_started = listener_state != ListenerState::inactive && !stop_.stop_requested();
    result.accepting = result.listeners_started && listener_state == ListenerState::accepting;
    result.accept_cooldown = result.listeners_started && listener_state == ListenerState::cooldown;
    result.connection_capacity_available = result.active < std::min(options_.max_connections, options_.users.max_sessions);
    result.accept_pauses = accept_pauses_.load();
    result.transport_security = {tracked_ips_.load(), tracked_ipv6_64_.load(), tracked_ipv6_48_.load(),
        history_rejected_.load(), accept_rate_pauses_.load(), tls_rate_rejected_.load(),
        input_rate_closed_.load(), parser_work_closed_.load()};
    {
        std::lock_guard lock(user_snapshot_mu_);
        result.user_capacity_status = user_capacity_status_;
    }
    if (observed != 0) {
        result.observed_unix_ms = observed;
        result.observed_at = observed_at_.load(std::memory_order_relaxed);
    }
    return result;
}

users::PresenceDirectory TcpServer::presence() const {
    std::lock_guard lock(user_snapshot_mu_);
    return presence_;
}

} // namespace dc24h::network
