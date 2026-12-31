#pragma once

#include "dc24h/users/session.hpp"
#include "dc24h/users/nick_manager.hpp"
#include "dc24h/users/user_registry.hpp"
#include "dc24h/users/limits.hpp"
#include "dc24h/users/statistics.hpp"

#include <array>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <variant>
#include <vector>

namespace dc24h::users {
enum class RegistryError {
    stale_id, capacity_reached, missing, not_closed,
    duplicate_sid, duplicate_cid, duplicate_nickname, user_capacity_reached, role_capacity_reached
};
using Registration = std::variant<const Session*, RegistryError>;
using MutationResult = std::optional<std::variant<RegistryError, SessionError>>;

struct AuthenticatedRoleChange {
    SessionId session;
    accounts::Role role;
    TimePoint time{};
    MutationResult error{};
};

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
struct ShareTotals {
    std::uint64_t bytes{};
    std::uint64_t files{};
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
    // The owner-thread observer cannot throw or mutate this registry.
    explicit SessionManager(Limits limits, ClosingObserver closing = {});
    SessionManager(const SessionManager&) = delete;
    SessionManager& operator=(const SessionManager&) = delete;
    SessionManager(SessionManager&&) = delete;
    SessionManager& operator=(SessionManager&&) = delete;
    // Prepare associated state before publishing the model or incrementing counters.
    // The callback may throw and may read existing state, but must not mutate this registry.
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
    // A verified, ready account can move to another public role in place.
    [[nodiscard]] MutationResult update_authenticated_role(SessionId id, accounts::Role role, TimePoint now) noexcept;
    // Apply one account snapshot. Requests are in strictly increasing SessionId
    // order. If planning cannot allocate, no role or reservation is changed.
    void update_authenticated_roles(std::span<AuthenticatedRoleChange> changes);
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
    [[nodiscard]] std::optional<RegistryError> remove(SessionId id, TimePoint now = Clock::now()) noexcept;
    [[nodiscard]] std::optional<Snapshot> snapshot(SessionId id) const;
    // Strictly increasing IDs after an exclusive cursor; no live iterators escape.
    // Independent point-in-time pages, not a frozen multi-page transaction.
    [[nodiscard]] std::vector<Snapshot> page(std::uint64_t after = 0, std::size_t limit = 64) const;
    // Current identified/ready membership only, ordered by local lifetime ID.
    // No profile copies; the caller stays on the owner thread while resolving.
    [[nodiscard]] std::vector<SessionId> public_users(std::uint64_t after = 0, std::size_t limit = 64) const;
    // Owning snapshot of ready session IDs in lifetime order, bounded by capacity().
    // An optional selector reads each ready model without mutating the registry.
    [[nodiscard]] std::vector<SessionId> ready_users(
        const std::function<bool(const Session&)>& select = {}) const;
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
    // Current ready users' declared values, saturated at UINT64_MAX.
    [[nodiscard]] ShareTotals ready_share_totals() const noexcept;
    [[nodiscard]] std::size_t size() const noexcept { return sessions_.size(); }
    [[nodiscard]] std::size_t capacity() const noexcept { return limits_.max_sessions; }
    [[nodiscard]] bool sessions_full() const noexcept { return size() >= capacity(); }
    // Apply to future admissions while preserving existing session reservations.
    void set_user_capacity(const UserCapacity& capacity, TimePoint now = Clock::now());
    [[nodiscard]] std::size_t user_capacity() const noexcept { return limits_.max_users; }
    [[nodiscard]] CapacityUsage capacity_usage() const noexcept;
    [[nodiscard]] CapacityPressure capacity_pressure(TimePoint now) const noexcept;
    // Includes identified, ready and closing/closed registrations until remove.
    [[nodiscard]] bool users_full() const noexcept { return identified_users() >= user_capacity(); }
    [[nodiscard]] bool role_full(accounts::Role role) const noexcept;
    [[nodiscard]] std::optional<RegistryError> user_capacity_error(accounts::Role role) const noexcept;
    [[nodiscard]] std::size_t identified_users() const noexcept { return users_.size(); }
private:
    [[nodiscard]] Session* mutable_find(SessionId id) noexcept;
    [[nodiscard]] bool rank_full(unsigned rank) const noexcept;
    [[nodiscard]] static MutationResult validate_role_change(const Session* session, std::optional<unsigned> rank,
        TimePoint now) noexcept;
    void apply_role_change(Session& session, accounts::Role role, unsigned rank, TimePoint now) noexcept;
    void erase_identity(SessionId id) noexcept;
    void record_transition(Phase before, const Session& model) noexcept;
    void update_ready_share(ShareTotals previous, ShareTotals current) noexcept;
    struct ShareSum {
        std::uint64_t low{};
        std::size_t high{};
        void replace(std::uint64_t previous, std::uint64_t current) noexcept;
        [[nodiscard]] std::uint64_t capped() const noexcept;
    };
    struct NearLimitTime {
        std::optional<TimePoint> since;
        std::uint64_t elapsed_ticks{};
        void observe(std::size_t reserved, std::size_t maximum, TimePoint now) noexcept;
        [[nodiscard]] std::uint64_t seconds(TimePoint now) const noexcept;
    };
    template<class Operation>
    MutationResult mutate(SessionId id, Operation operation) noexcept {
        auto* model = mutable_find(id);
        if (!model) { return RegistryError::missing; }
        const auto before = model->phase();
        const bool immediate = model->immediate();
        if (const auto error = operation(*model)) { return *error; }
        record_transition(before, *model);
        if (closing_ && model->closing() && (before != model->phase() || immediate != model->immediate())) {
            closing_(id);
        }
        return {};
    }
    Statistics statistics_{};
    ShareSum ready_shared_bytes_, ready_shared_files_;
    Limits limits_;
    ClosingObserver closing_;
    std::uint64_t presence_revision_{};
    std::array<std::size_t, accounts::role_catalog.size()> users_by_rank_{};
    std::size_t adcs_sessions_{};
    NearLimitTime sessions_near_limit_, users_near_limit_;
    std::uint64_t greatest_id_{};
    std::map<std::uint64_t, std::unique_ptr<Session>> sessions_;
    // Both indexes hold public members in lifetime order. Moving a node to
    // ready_members_ keeps readiness allocation-free and bounds ready-only reads.
    std::map<std::uint64_t, const Session*> identified_members_;
    std::map<std::uint64_t, const Session*> ready_members_;
    UserRegistry users_;
    NickManager nicknames_;
};
} // namespace dc24h::users
