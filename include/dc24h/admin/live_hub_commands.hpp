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
inline constexpr std::string_view webadmin_usage =
    "Use !webadmin, !webadmin get config, !webadmin get <key>, or !webadmin set <key> [value]";
inline constexpr std::string_view hublist_usage =
    "!hublist [list | add <number> [address|port <value>] | del <number> [address|port <value>] | set max_entries <limit>]";

enum class HubCommand {
    help, hubinfo, sysinfo, webadmin, hublist, reload, restart, banlist, kick, mute, unmute, ban, tempban, unban,
    warn, kickcheck, kickconfirm, kicklater, kickcancel, kickwatch, modstatus, kickpause, messages,
};

struct HubCommandJob {
    HubCommandJob(users::AuthSession session, HubCommand action, std::string_view arguments)
        : actor(session), command(action), input(arguments) {}

    const users::AuthSession actor;
    const HubCommand command;
    const std::string input;
    std::string reply;
    std::string_view error;
    bool restart{};
    // Publishes the result to the reactor once the worker has finished.
    std::atomic<bool> complete{};
};

// One pending Owner request. Storage, host API and OS calls run off the reactor.
class LiveHubCommands final {
public:
    bool submit(std::shared_ptr<HubCommandJob> job) {
        std::lock_guard lock(mutex_);
        if (job_ || restarting_) { return false; }
        job_ = std::move(job);
        pending_.notify_one();
        return true;
    }

    [[nodiscard]] std::shared_ptr<HubCommandJob> wait(std::stop_token stop) {
        std::unique_lock lock(mutex_);
        if (!pending_.wait(lock, stop, [&] { return job_ && !job_->complete.load(); }) || stop.stop_requested()) {
            return {};
        }
        return job_;
    }

    [[nodiscard]] std::shared_ptr<HubCommandJob> take_reply() {
        std::lock_guard lock(mutex_);
        if (!job_ || !job_->complete.load()) { return {}; }
        restarting_ = job_->restart;
        return std::move(job_);
    }

private:
    std::mutex mutex_;
    std::condition_variable_any pending_;
    std::shared_ptr<HubCommandJob> job_;
    bool restarting_{};
};
}
