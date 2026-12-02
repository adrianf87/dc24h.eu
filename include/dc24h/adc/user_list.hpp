#pragma once

#include "dc24h/adc/inf.hpp"
#include "dc24h/text/public_text.hpp"
#include "dc24h/users/session_manager.hpp"

#include <functional>
#include <string>
#include <utility>
#include <vector>

namespace dc24h::adc {
enum class UserListError { invalid_state, invalid_identity, inconsistent_source, output_limit };

// One prepared welcome frame. The wire is the encoding measured for the output
// budget. Login queues that encoding and does not serialize the message again.
struct PreparedWelcomeFrame {
    Message message;
    std::string wire;
};

// Owned, preflighted welcome: hub INF, existing users by local SessionId, own
// INF last. Only the output owner may mark that final frame as a completion.
class InitialUserList final {
public:
    [[nodiscard]] const std::vector<PreparedWelcomeFrame>& frames() const noexcept { return frames_; }
    [[nodiscard]] std::size_t wire_bytes() const noexcept { return bytes_; }
    [[nodiscard]] std::vector<PreparedWelcomeFrame> release() && { return std::move(frames_); }
private:
    friend class UserList;
    InitialUserList(std::vector<PreparedWelcomeFrame> frames, std::size_t bytes)
        : frames_(std::move(frames)), bytes_(bytes) {}
    std::vector<PreparedWelcomeFrame> frames_;
    std::size_t bytes_;
};
using UserListResult = std::variant<InitialUserList, UserListError>;
[[nodiscard]] Message hub_information(std::string_view name);

// Single owner/thread, read-only during prepare. The trusted lookup borrows
// the matching peer's validated public ClientInfo and must not mutate state.
// No persistent duplicate user store, clocks, sockets or output queue here.
class UserList final {
public:
    using InfoLookup = std::function<const ClientInfo*(users::SessionId)>;
    explicit UserList(const users::SessionManager& sessions) noexcept : sessions_(sessions) {}
    UserList(const UserList&) = delete;
    UserList& operator=(const UserList&) = delete;
    UserList(UserList&&) = delete;
    UserList& operator=(UserList&&) = delete;
    [[nodiscard]] UserListResult prepare(users::SessionId joining, const ClientSession& client,
        const InfoLookup& lookup, std::size_t available_wire_bytes,
        std::string_view hub_name = text::default_hub_name) const;
private:
    const users::SessionManager& sessions_;
};
} // namespace dc24h::adc
