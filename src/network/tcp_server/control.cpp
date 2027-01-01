#include "internal.hpp"

namespace dc24h::network {
using namespace tcp_detail;

bool TcpServer::run_moderation(std::function<void(adc::LoginHub&)> action) {
    if (!listeners_started()) { return false; }
    auto job = std::make_shared<ModerationJob>(std::move(action));
    {
        std::lock_guard lock(moderation_mu_);
        if (moderation_job_ || !listeners_started()) { return false; }
        moderation_job_ = job;
    }
    wake_reactor();
    std::unique_lock lock(job->mutex);
    if (!job->done.wait_until(lock, job->deadline, [&] { return job->completed || job->cancelled; })) {
        job->cancelled = true;
    }
    return job->completed;
}

void TcpServer::cancel_moderation() noexcept {
    std::shared_ptr<ModerationJob> job;
    {
        const std::lock_guard lock(moderation_mu_);
        job = std::move(moderation_job_);
    }
    if (job) {
        const std::lock_guard lock(job->mutex);
        job->cancelled = true;
        job->done.notify_one();
    }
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
