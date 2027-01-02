#pragma once

#include "dc24h/adc/inf.hpp"
#include "dc24h/adc/serializer.hpp"
#include "dc24h/hub/profile.hpp"
#include "dc24h/users/session_manager.hpp"

#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace dc24h::adc {
enum class UserListError { invalid_state, invalid_identity, inconsistent_source, output_limit };

// Welcome plans share immutable frames. Every queued copy counts toward the
// recipient and hub output budgets.
using SharedWelcomeFrame = std::shared_ptr<const PreparedFrame>;

// Owned, preflighted welcome: hub INF, existing users by local SessionId, own
// INF last. Only the output owner may mark that final frame as a completion.
class InitialUserList final {
public:
    [[nodiscard]] const std::vector<SharedWelcomeFrame>& frames() const noexcept { return frames_; }
    [[nodiscard]] std::size_t wire_bytes() const noexcept { return bytes_; }
    [[nodiscard]] std::size_t online_users() const noexcept { return online_users_; }
    [[nodiscard]] long double shared_bytes() const noexcept { return shared_bytes_; }
    [[nodiscard]] std::vector<SharedWelcomeFrame> release() && { return std::move(frames_); }
private:
    friend class UserList;
    InitialUserList(std::vector<SharedWelcomeFrame> frames, std::size_t bytes,
        std::size_t online_users, long double shared_bytes)
        : frames_(std::move(frames)), bytes_(bytes), online_users_(online_users), shared_bytes_(shared_bytes) {}
    std::vector<SharedWelcomeFrame> frames_;
    std::size_t bytes_;
    std::size_t online_users_;
    long double shared_bytes_;
};
using UserListResult = std::variant<InitialUserList, UserListError>;
[[nodiscard]] Message hub_information(const hub::Profile& profile, bool include_failover = true);

// The trusted owner may supply the cache for the given lifetime. It clears the
// cached frame whenever the client's validated public information changes.
class UserList final {
public:
    struct MemberInfo {
        const ClientInfo* info{};
        SharedWelcomeFrame* cached_frame{};
    };
    using InfoLookup = std::function<MemberInfo(users::SessionId)>;
    explicit UserList(const users::SessionManager& sessions) noexcept : sessions_(sessions) {}
    UserList(const UserList&) = delete;
    UserList& operator=(const UserList&) = delete;
    UserList(UserList&&) = delete;
    UserList& operator=(UserList&&) = delete;
    [[nodiscard]] static std::optional<Message> public_inf(const users::Session& member, const ClientInfo& info);
    [[nodiscard]] UserListResult prepare(users::SessionId joining, const ClientSession& client,
        const InfoLookup& lookup, std::size_t available_wire_bytes,
        const hub::Profile& profile = {}, bool include_hub_info = true, std::optional<Message> bot = {}) const;
private:
    const users::SessionManager& sessions_;
};
} // namespace dc24h::adc
