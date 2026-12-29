#include "reactor.hpp"

namespace dc24h::network {
using namespace tcp_detail;

void TcpServer::Reactor::update_running_hub() {
    update_access_policy();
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
    login.poll_moderation();
    std::shared_ptr<ModerationJob> job;
    {
        std::lock_guard lock(server.moderation_mu_);
        job = std::move(server.moderation_job_);
    }
    if(job){
        std::lock_guard lock(job->mutex);
        if(!job->cancelled){
            try {
                job->action(login);
                job->completed = true;
            } catch (...) { job->cancelled = true; }
            job->done.notify_one();
        }
    }
    if (server.listener_state_.load() == ListenerState::cooldown && Clock::now() >= resume_accepting) { rearm_listeners(); }
}

void TcpServer::Reactor::update_access_policy() {
    if(auto policy=std::atomic_load(&server.pending_bans_);policy!=current_bans){
        const auto closed=static_cast<std::uint64_t>(login.replace_bans(policy));
        current_bans=std::move(policy);
        if(server.ban_applied_.load()!=std::numeric_limits<std::uint64_t>::max()){server.ban_applied_.fetch_add(1);}
        const auto before=server.ban_closed_.load();
        server.ban_closed_.store(before+std::min(closed,std::numeric_limits<std::uint64_t>::max()-before));
        if (closed != 0) { server.logger_.event_json(JsonCategory::admin, "ban_policy_enforced", {{"connections_closed", closed}}); }
    }
    login.replace_authentication(std::atomic_load(&server.pending_authentication_));
}

} // namespace dc24h::network
