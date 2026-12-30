#pragma once
#include "dc24h/bans/bans.hpp"
#include "dc24h/admin/kick.hpp"
#include <array>
#include <atomic>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>

namespace dc24h::admin {
// Reactor and dedicated SQL worker exchange bounded requests. No SQL or
// credential plaintext on the reactor, no session references on the worker.
// Release/acquire state transitions publish the non-atomic payload fields.
enum class LiveAction { ban, unban, kick, banlist, kick_status, ban_status };
enum class LiveState { queued, working, prepared, finish, complete, failed };
struct LiveJob {
    LiveAction action{};
    std::uint64_t actor_session{},actor_account{},target{},duration{};
    accounts::Role actor_role{accounts::Role::guest};
    bans::Kind kind{bans::Kind::cid};
    std::string subject,reason;
    std::string category{"other"};
    std::uint64_t record_id{}, policy_revision{}, record_revision{};
    admin::KickError kick_result{admin::KickError::forbidden};
    // Ban lists move one repository page at a time through the same job.
    std::uint64_t ban_cursor{};
    std::size_t ban_reply_offset{};
    std::string reply;
    std::string_view refusal;
    bool succeeded{};
    std::atomic<LiveState> state{LiveState::queued};
};
class LiveModeration final {
public:
    using Slots=std::array<std::shared_ptr<LiveJob>,32>;
    explicit LiveModeration(std::string instance = make_moderation_instance()) : instance_(std::move(instance)) {}
    [[nodiscard]] const std::string& instance() const noexcept { return instance_; }
    bool submit(std::shared_ptr<LiveJob> job) {
        std::lock_guard lock(mutex_);
        // One outstanding operation per authenticated account.
        for(const auto& slot:slots_){if(slot&&slot->actor_account==job->actor_account){return false;}}
        for(auto& slot:slots_){if(!slot){slot=std::move(job);return true;}}
        return false;
    }
    [[nodiscard]] Slots snapshot() {
        std::lock_guard lock(mutex_);return slots_;
    }
    void release(const std::shared_ptr<LiveJob>& job) {
        std::lock_guard lock(mutex_);
        for(auto& slot:slots_){if(slot==job){slot.reset();return;}}
    }
private:
    const std::string instance_;
    std::mutex mutex_;
    Slots slots_{};
};
} // namespace dc24h::admin
