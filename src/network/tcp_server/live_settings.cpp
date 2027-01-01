#include "reactor.hpp"

namespace dc24h::network {
using namespace tcp_detail;

void TcpServer::Reactor::update_live_settings() {
    if (server.options_.current_live_settings) {
        auto settings = server.options_.current_live_settings();
        if (settings && settings != active_settings) {
            if (settings->idle_timeout != active_settings->idle_timeout) {
                // This is a configuration change, not part of the steady-state loop.
                for (auto& [id, connection] : connections) { modified.push(connection.modified); }
            }
            login.update_chat(settings->chat_policy, settings->welcome, settings->motd);
            active_settings = std::move(settings);
        }
    }
}

void TcpServer::Reactor::update_running_hub() {
    login.poll_moderation();
    std::shared_ptr<ModerationJob> job;
    {
        const std::lock_guard lock(server.moderation_mu_);
        job = std::move(server.moderation_job_);
    }
    if (job) {
        const std::lock_guard lock(job->mutex);
        if (!job->cancelled && server.listeners_started() && Clock::now() < job->deadline) {
            try {
                job->action(login);
                job->completed = true;
            } catch (...) { /* The requester receives a failed handoff. */ }
        }
        job->cancelled = !job->completed;
        job->done.notify_one();
    }
    if (server.listener_state_.load() == ListenerState::cooldown && Clock::now() >= resume_accepting) { rearm_listeners(); }
}

void TcpServer::Reactor::update_access_policy() {
    if(auto policy=std::atomic_load(&server.pending_bans_);policy!=current_bans){
        const auto closed=static_cast<std::uint64_t>(login.replace_bans(policy));
        current_bans=std::move(policy);
        auto& refresh = totals.ban_refresh;
        constexpr auto maximum = std::numeric_limits<std::uint64_t>::max();
        if (refresh.applied != maximum) { ++refresh.applied; }
        refresh.sessions_closed += std::min(closed, maximum - refresh.sessions_closed);
        if (closed != 0) { server.logger_.event_json(JsonCategory::admin, "ban_policy_enforced", {{"connections_closed", closed}}); }
    }
    login.replace_authentication(std::atomic_load(&server.pending_authentication_));
}

} // namespace dc24h::network
