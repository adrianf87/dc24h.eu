#pragma once

#include "dc24h/users/session.hpp"
#include "dc24h/users/nick_manager.hpp"
#include "dc24h/users/user_registry.hpp"
#include "dc24h/users/limits.hpp"
#include "dc24h/users/statistics.hpp"

#include <array>
#include <chrono>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <variant>
#include <vector>

namespace dc24h::users {
enum class RegistryError {
    stale_id, capacity_reached, missing, not_closed,
    duplicate_sid, duplicate_cid, duplicate_nickname, user_capacity_reached, role_capacity_reached
};
using Registration = std::variant<const Session*, RegistryError>;
using MutationResult = std::optional<std::variant<RegistryError, SessionError>>;

inline constexpr std::size_t presence_capacity = 64;
struct PresenceUser {
    std::uint64_t session_id{};
    std::array<char, 4> sid{};
    std::array<char, 64> nickname{};
    std::uint8_t nickname_len{};
    Transport transport{Transport::adc};
    accounts::Role role{accounts::Role::guest};
    bool public_muted{false};
    bool private_muted{false};
};
struct PresenceDirectory {
    bool truncated{false};
    std::uint32_t count{0};
    std::array<PresenceUser, presence_capacity> users{};
};

// One owner/thread. Models and public identity indexes have one owner. Borrowed
// references are const; all managed mutations pass through this registry.
// References survive operations on OTHER IDs; removal invalidates them.
class SessionManager final {
public:
    static constexpr std::size_t max_capacity = Limits::max_capacity;
    static constexpr std::size_t max_page_size = 256;
    using ClosingObserver = std::function<void(SessionId)>;
    explicit SessionManager(std::size_t capacity);
    // The owner-thread observer only schedules transport work and cannot throw.
    explicit SessionManager(Limits limits, ClosingObserver closing = {});
    SessionManager(const SessionManager&) = delete;
    SessionManager& operator=(const SessionManager&) = delete;
    SessionManager(SessionManager&&) = delete;
    SessionManager& operator=(SessionManager&&) = delete;
    // Prepare associated state before publishing the model or incrementing counters.
    // The callback may throw and must not re-enter this registry.
    [[nodiscard]] Registration add(SessionId id, Transport transport, TimePoint accepted,
        const std::function<void(const Session&)>& prepare = {});
    [[nodiscard]] const Session* find(SessionId id) const noexcept;
    // Exact, case-sensitive public keys; includes identified/ready/closing and
    // finalized entries until remove. Check ready() before application routing.
    [[nodiscard]] const Session* by_sid(std::string_view sid) const noexcept;
    [[nodiscard]] const Session* by_cid(std::string_view cid) const noexcept;
    [[nodiscard]] const Session* by_nickname(std::string_view nickname) const noexcept;
    // Same public User held by the indexed Session; valid until its next User
    // mutation/removal. A lookup does not imply ready() or account privileges.
    [[nodiscard]] const User* user_by_sid(std::string_view sid) const noexcept;
    [[nodiscard]] const User* user_by_cid(std::string_view cid) const noexcept;
    [[nodiscard]] MutationResult start_negotiation(SessionId id, TimePoint now) noexcept;
    // The authentication adapter supplies the verified role before welcome.
    [[nodiscard]] MutationResult identify(SessionId id, User user, TimePoint now,
        accounts::Role role = accounts::Role::guest);
    [[nodiscard]] MutationResult update_user(SessionId id, User user, TimePoint now);
    [[nodiscard]] MutationResult rename(SessionId id, std::string_view nickname, TimePoint now);
    [[nodiscard]] MutationResult mark_ready(SessionId id, TimePoint now) noexcept;
    // Trusted authentication adapter only: caller proves PAS before the final
    // own-INF LF. Atomic, no-throw binding plus readiness; never upgrades guests.
    [[nodiscard]] MutationResult mark_authenticated_ready(SessionId id, accounts::AccountId account, TimePoint now,
        accounts::Role role = accounts::Role::registered) noexcept;
    // Trusted moderation adapter only; authorization belongs to Admin Core.
    [[nodiscard]] MutationResult set_chat_mute(SessionId id,ChatMute state,TimePoint now) noexcept;
    [[nodiscard]] std::optional<AuthSession> authenticated(SessionId id) const noexcept;
    // Owning ready-only account-filtered pages in lifetime-ID order. A snapshot
    // is historical data; resolve the ID again before authorizing any action.
    [[nodiscard]] std::vector<AuthSession> authenticated_page(accounts::AccountId account,
        std::uint64_t after = 0, std::size_t limit = 64) const;
    [[nodiscard]] MutationResult begin_close(SessionId id, CloseCause cause, TimePoint now) noexcept;
    [[nodiscard]] MutationResult force_close(SessionId id, CloseCause cause, TimePoint now) noexcept;
    [[nodiscard]] MutationResult finish_close(SessionId id, CloseCause cause, TimePoint now) noexcept;
    // Cleanup owner finalizes the model before removal. Index reservations stay
    // until removal; no implicit close or early nickname/CID reuse during drain.
    [[nodiscard]] std::optional<RegistryError> remove(SessionId id) noexcept;
    [[nodiscard]] std::optional<Snapshot> snapshot(SessionId id) const;
    // Strictly increasing IDs after an exclusive cursor; no live iterators escape.
    // Independent point-in-time pages, not a frozen multi-page transaction.
    [[nodiscard]] std::vector<Snapshot> page(std::uint64_t after = 0, std::size_t limit = 64) const;
    // Current identified/ready membership only, ordered by local lifetime ID.
    // No profile copies; the caller stays on the owner thread while resolving.
    [[nodiscard]] std::vector<SessionId> public_users(std::uint64_t after = 0, std::size_t limit = 64) const;
    [[nodiscard]] const Session* next_public_user(std::uint64_t after) const noexcept;
    // Ready sessions only, in lifetime-id order. Fixed buffers, no allocation.
    // A SID that is not 4 bytes, or a nickname outside 1..64 bytes without
    // controls, is omitted and marks the directory truncated. No CID, address,
    // account id or profile is copied.
    void export_presence(PresenceDirectory& out) const noexcept;
    [[nodiscard]] std::uint64_t presence_revision() const noexcept { return presence_revision_; }
    [[nodiscard]] SessionCounts counts() const noexcept { return statistics_.sessions; }
    // Constant-time owning snapshot, on the owner thread only. Failed/repeated
    // operations do not count as new transitions. Totals saturate at UINT64_MAX.
    [[nodiscard]] Statistics statistics() const noexcept { return statistics_; }
    [[nodiscard]] std::size_t size() const noexcept { return sessions_.size(); }
    [[nodiscard]] std::size_t capacity() const noexcept { return limits_.max_sessions; }
    // Apply to future admissions while preserving existing session reservations.
    void set_user_capacity(const UserCapacity& capacity);
    [[nodiscard]] std::size_t user_capacity() const noexcept { return limits_.max_users; }
    // Includes identified, ready and closing/closed registrations until remove.
    [[nodiscard]] bool users_full() const noexcept { return identified_users() >= user_capacity(); }
    [[nodiscard]] bool role_full(accounts::Role role) const noexcept;
    [[nodiscard]] std::size_t identified_users() const noexcept { return users_.size(); }
private:
    [[nodiscard]] Session* mutable_find(SessionId id) noexcept;
    [[nodiscard]] bool rank_full(unsigned rank) const noexcept;
    void erase_identity(SessionId id) noexcept;
    void record_transition(Phase before, Phase after, std::optional<std::uint64_t> login_ms) noexcept;
    template<class Operation>
    MutationResult mutate(SessionId id, Operation operation) noexcept {
        auto* model = mutable_find(id);
        if (!model) { return RegistryError::missing; }
        const auto before = model->phase();
        const bool immediate = model->immediate();
        if (const auto error = operation(*model)) { return *error; }
        std::optional<std::uint64_t> login_ms;
        if (before != model->phase() && model->phase() == Phase::ready) {
            const auto& timeline = model->timeline();
            if (timeline.ready && *timeline.ready >= timeline.accepted) {
                const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                    *timeline.ready - timeline.accepted);
                if (elapsed.count() >= 0) { login_ms = static_cast<std::uint64_t>(elapsed.count()); }
            }
        }
        record_transition(before, model->phase(), login_ms);
        if (closing_ && model->closing() && (before != model->phase() || immediate != model->immediate())) {
            closing_(id);
        }
        return {};
    }
    Statistics statistics_{};
    Limits limits_;
    ClosingObserver closing_;
    std::uint64_t presence_revision_{};
    std::array<std::size_t, accounts::role_catalog.size()> users_by_rank_{};
    std::uint64_t greatest_id_{};
    std::map<std::uint64_t, std::unique_ptr<Session>> sessions_;
    UserRegistry users_;
    NickManager nicknames_;
};
} // namespace dc24h::users
