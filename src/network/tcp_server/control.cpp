#include "internal.hpp"

namespace dc24h::network {
using namespace tcp_detail;

std::optional<admin::KickError> TcpServer::request_kick(admin::VerifiedKickActor actor,std::uint64_t target,
                                                       std::string_view reason) {
    if(!listeners_started()){return std::nullopt;}
    if(reason.size()>admin::max_kick_reason_bytes){return admin::KickError::invalid_reason;}
    auto job=std::make_shared<KickJob>(actor,target,reason);
    {
        std::lock_guard lock(kick_mu_);
        if(kick_job_||!listeners_started()){return std::nullopt;}
        kick_job_=job;
    }
    std::unique_lock lock(job->mutex);
    if(!job->done.wait_for(lock,std::chrono::milliseconds(1500),[&]{return job->result.has_value()||job->cancelled;})){
        job->cancelled=true; // cancellation precedes execution under this same lock
        return std::nullopt;
    }
    return job->result;
}

void TcpServer::publish_bans(std::shared_ptr<const bans::Directory> policy) noexcept {
    if (!policy) { return; }
    std::atomic_store(&pending_bans_, std::move(policy));
    wake_reactor();
}

void TcpServer::publish_authentication(std::shared_ptr<const adc::AuthenticationSource> policy) noexcept {
    std::atomic_store(&pending_authentication_, std::move(policy));
    wake_reactor();
}

bool TcpServer::reload_tls() {
    if (options_.tls_reload_hostname.empty() || !listeners_started() || !std::atomic_load(&tls_context_)) {
        logger_.event_json(JsonCategory::admin, "tls_context_reload", {{"outcome", "unavailable"}});
        return false;
    }
    try {
        auto replacement = std::make_shared<const adcs::Context>(options_.tls_certificate, options_.tls_private_key,
                                                                 options_.tls_reload_hostname, stop_.get_token());
        if (stop_.stop_requested()) { return false; }
        std::atomic_store(&tls_context_, std::move(replacement));
        logger_.info("ADCS TLS context reloaded");
        logger_.event_json(JsonCategory::admin, "tls_context_reload", {{"outcome", "completed"}});
        return true;
    } catch (const std::exception&) {
        logger_.warning("ADCS TLS reload refused; existing context retained");
        logger_.event_json(JsonCategory::admin, "tls_context_reload", {{"outcome", "refused"}});
        return false;
    }
}

} // namespace dc24h::network
