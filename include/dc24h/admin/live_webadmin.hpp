#pragma once

#include "dc24h/users/session.hpp"

#include <atomic>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <stop_token>
#include <string>
#include <string_view>
#include <utility>

namespace dc24h::admin {
inline constexpr std::string_view webadmin_usage = "Use !webadmin, !webadmin get <key>, or !webadmin set <key> [value]";

struct WebAdminJob {
    WebAdminJob(users::AuthSession session, std::string_view command) : actor(session), input(command) {}

    const users::AuthSession actor;
    const std::string input;
    std::string reply;
    std::string_view error;
    // Publishes reply to the reactor once the worker has finished.
    std::atomic<bool> complete{};
};

// One pending request for the Owner. Storage and host API calls run off the reactor.
class LiveWebAdmin final {
public:
    bool submit(std::shared_ptr<WebAdminJob> job) {
        std::lock_guard lock(mutex_);
        if (job_) { return false; }
        job_ = std::move(job);
        pending_.notify_one();
        return true;
    }

    [[nodiscard]] std::shared_ptr<WebAdminJob> wait(std::stop_token stop) {
        std::unique_lock lock(mutex_);
        if (!pending_.wait(lock, stop, [&] { return job_ && !job_->complete.load(); }) || stop.stop_requested()) {
            return {};
        }
        return job_;
    }

    [[nodiscard]] std::shared_ptr<WebAdminJob> take_reply() {
        std::lock_guard lock(mutex_);
        return job_ && job_->complete.load() ? std::move(job_) : nullptr;
    }

private:
    std::mutex mutex_;
    std::condition_variable_any pending_;
    std::shared_ptr<WebAdminJob> job_;
};
}
