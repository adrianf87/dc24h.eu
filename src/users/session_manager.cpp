#include "dc24h/users/session_manager.hpp"
#include "dc24h/security/roles.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <exception>
#include <limits>
#include <stdexcept>
#include <type_traits>
#include <utility>

namespace dc24h::users {
namespace {
ShareTotals declared_share(const User& user) noexcept {
    const auto& profile = user.profile().data();
    return {static_cast<std::uint64_t>(profile.shared_bytes.value_or(0)),
            static_cast<std::uint64_t>(profile.shared_files.value_or(0))};
}

void increment(std::uint64_t& value) noexcept {
    if (value != std::numeric_limits<std::uint64_t>::max()) { ++value; }
}
using UnsignedDuration = std::chrono::duration<std::uint64_t, Clock::period>;

std::uint64_t ticks_between(TimePoint start, TimePoint end) noexcept {
    if (end < start) { return 0; }
    // The full time-point range can be wider than a signed Clock::duration.
    using Ticks = std::make_unsigned_t<Clock::duration::rep>;
    return static_cast<Ticks>(static_cast<Ticks>(end.time_since_epoch().count()) -
                              static_cast<Ticks>(start.time_since_epoch().count()));
}
std::uint64_t saturating_add(std::uint64_t left, std::uint64_t right) noexcept {
    return left + std::min(right, std::numeric_limits<std::uint64_t>::max() - left);
}
std::size_t& phase_count(SessionCounts& counts, Phase phase) noexcept {
    switch (phase) {
    case Phase::accepted: return counts.accepted;
    case Phase::negotiating: return counts.negotiating;
    case Phase::identified: return counts.identified;
    case Phase::ready: return counts.ready;
    case Phase::closing: return counts.closing;
    case Phase::closed: return counts.closed;
    }
    std::terminate();
}
} // namespace
SessionManager::SessionManager(std::size_t capacity) : SessionManager(Limits{capacity,capacity}) {}
SessionManager::SessionManager(Limits limits, ClosingObserver closing) : limits_(limits.bounded_by(limits.max_sessions)),
    closing_(std::move(closing)),
    users_(limits_.max_sessions), nicknames_(limits_.max_sessions) {}

void SessionManager::ShareSum::replace(std::uint64_t previous, std::uint64_t current) noexcept {
    // Retain the exact sum so departures can bring it back below the cap.
    // The carry is bounded by the maximum number of sessions.
    if (low < previous) { --high; }
    low -= previous;
    low += current;
    if (low < current) { ++high; }
}

std::uint64_t SessionManager::ShareSum::capped() const noexcept {
    return high == 0 ? low : std::numeric_limits<std::uint64_t>::max();
}

void SessionManager::update_ready_share(ShareTotals previous, ShareTotals current) noexcept {
    ready_shared_bytes_.replace(previous.bytes, current.bytes);
    ready_shared_files_.replace(previous.files, current.files);
}

ShareTotals SessionManager::ready_share_totals() const noexcept {
    return {ready_shared_bytes_.capped(), ready_shared_files_.capped()};
}

void SessionManager::set_user_capacity(const UserCapacity& capacity, TimePoint now) {
    if (!capacity.valid()) { throw std::invalid_argument("Invalid user limits"); }
    limits_.max_users = std::min(capacity.global.value(), limits_.max_sessions);
    for (std::size_t rank = 0; rank < capacity.by_rank.size(); ++rank) {
        limits_.max_users_by_rank[rank] = capacity.by_rank[rank].value();
    }
    users_near_limit_.observe(identified_users(), user_capacity(), now);
}

CapacityUsage SessionManager::capacity_usage() const noexcept {
    CapacityUsage usage{{capacity(), size()}, {user_capacity(), identified_users()}};
    usage.adc_sessions = size() - adcs_sessions_;
    usage.adcs_sessions = adcs_sessions_;
    for (std::size_t rank = 0; rank < usage.by_rank.size(); ++rank) {
        const auto cap = limits_.max_users_by_rank[rank];
        usage.by_rank[rank] = {cap == 0 ? usage.global.maximum : std::min(cap, usage.global.maximum), users_by_rank_[rank]};
    }
    return usage;
}

void SessionManager::NearLimitTime::observe(std::size_t reserved, std::size_t maximum, TimePoint now) noexcept {
    const bool near_limit = 100 * reserved >= CapacityPressure::threshold_percent * maximum;
    if (near_limit == since.has_value()) { return; }
    if (near_limit) {
        since = now;
    } else {
        elapsed_ticks = saturating_add(elapsed_ticks, ticks_between(*since, now));
        since.reset();
    }
}

std::uint64_t SessionManager::NearLimitTime::seconds(TimePoint now) const noexcept {
    const UnsignedDuration current{saturating_add(elapsed_ticks, ticks_between(since.value_or(now), now))};
    using Seconds = std::chrono::duration<std::uint64_t>;
    return std::chrono::duration_cast<Seconds>(current).count();
}

CapacityPressure SessionManager::capacity_pressure(TimePoint now) const noexcept {
    return {sessions_near_limit_.seconds(now), users_near_limit_.seconds(now)};
}

Registration SessionManager::add(SessionId id, Transport transport, TimePoint accepted,
                                 const std::function<void(const Session&)>& prepare) {
    if (id.value() <= greatest_id_) { return RegistryError::stale_id; }
    if (sessions_full()) { return RegistryError::capacity_reached; }
    // Allocate the node before the callback can commit associated state. Keep
    // it outside the live map until both the session and its peer are ready.
    decltype(sessions_) staged;
    const auto entry = staged.emplace(id.value(), std::make_unique<Session>(id, transport, accepted)).first;
    const auto* model = entry->second.get();
    // Associated state can already see this ID during preparation. The ID is
    // consumed even if the staged registration is rolled back.
    greatest_id_ = id.value();
    if (prepare) { prepare(*model); }
    sessions_.insert(staged.extract(entry));
    if (transport == Transport::adcs) { ++adcs_sessions_; }
    ++statistics_.sessions.total;
    ++statistics_.sessions.accepted;
    increment(statistics_.created_sessions);
    sessions_near_limit_.observe(size(), capacity(), accepted);
    return model;
}
Session* SessionManager::mutable_find(SessionId id) noexcept {
    const auto found = sessions_.find(id.value());
    return found == sessions_.end() ? nullptr : found->second.get();
}
const Session* SessionManager::find(SessionId id) const noexcept {
    const auto found = sessions_.find(id.value());
    return found == sessions_.end() ? nullptr : found->second.get();
}
const Session* SessionManager::by_sid(std::string_view sid) const noexcept {
    const auto id = users_.by_sid(sid);
    return id ? find(*id) : nullptr;
}
const Session* SessionManager::by_cid(std::string_view cid) const noexcept {
    const auto id = users_.by_cid(cid);
    return id ? find(*id) : nullptr;
}
const Session* SessionManager::by_nickname(std::string_view nickname) const noexcept {
    const auto id = nicknames_.owner(nickname);
    return id ? find(*id) : nullptr;
}
const User* SessionManager::user_by_sid(std::string_view sid) const noexcept {
    const auto* session = by_sid(sid);
    return session && session->user() ? &*session->user() : nullptr;
}
const User* SessionManager::user_by_cid(std::string_view cid) const noexcept {
    const auto* session = by_cid(cid);
    return session && session->user() ? &*session->user() : nullptr;
}
MutationResult SessionManager::start_negotiation(SessionId id, TimePoint now) noexcept {
    return mutate(id,[now](Session& model) { return model.start_negotiation(now); });
}
MutationResult SessionManager::mark_ready(SessionId id, TimePoint now) noexcept {
    return mutate(id, [now](Session& model) -> Result {
        if (model.phase() == Phase::identified && model.admission_rank_ != 0) { return SessionError::invalid_role; }
        return model.mark_ready(now);
    });
}
MutationResult SessionManager::set_chat_mute(SessionId id,ChatMute state,TimePoint now) noexcept {
    return mutate(id, [=, this](Session& model) {
        const auto before = model.chat_mute();
        const auto result = model.set_chat_mute(state, now);
        if (!result && before != state) { ++presence_revision_; }
        return result;
    });
}
MutationResult SessionManager::begin_close(SessionId id, CloseCause cause, TimePoint now) noexcept {
    return mutate(id,[=](Session& model) { return model.begin_close(cause,now); });
}
MutationResult SessionManager::force_close(SessionId id, CloseCause cause, TimePoint now) noexcept {
    return mutate(id,[=](Session& model) { return model.force_close(cause,now); });
}
MutationResult SessionManager::finish_close(SessionId id, CloseCause cause, TimePoint now) noexcept {
    return mutate(id,[=](Session& model) { return model.finish_close(cause,now); });
}
void SessionManager::erase_identity(SessionId id) noexcept {
    (void)users_.remove(id);
    (void)nicknames_.release(id);
}
bool SessionManager::rank_full(unsigned rank) const noexcept {
    const auto maximum = limits_.max_users_by_rank[rank];
    return maximum != 0 && users_by_rank_[rank] >= maximum;
}
bool SessionManager::role_full(accounts::Role role) const noexcept {
    const auto rank = security::role_rank(role);
    return rank && rank_full(*rank);
}
std::optional<RegistryError> SessionManager::user_capacity_error(accounts::Role role) const noexcept {
    if (users_full()) { return RegistryError::user_capacity_reached; }
    if (role_full(role)) { return RegistryError::role_capacity_reached; }
    return {};
}
MutationResult SessionManager::identify(SessionId id, User user, TimePoint now, accounts::Role role) {
    auto* model=mutable_find(id);
    if (!model) { return RegistryError::missing; }
    if (model->phase()!=Phase::negotiating) { return SessionError::invalid_state; }
    if (!model->valid_time(now)) { return SessionError::backwards_time; }
    if (!user.valid()) { return SessionError::invalid_identity; }
    const auto rank = security::role_rank(role);
    if (!rank) { return SessionError::invalid_role; }
    const auto& identity=user.identity();
    if (users_.by_sid(identity.sid())) { return RegistryError::duplicate_sid; }
    if (users_.by_cid(identity.cid())) { return RegistryError::duplicate_cid; }
    if (nicknames_.owner(identity.nickname())) { return RegistryError::duplicate_nickname; }
    if (const auto error = user_capacity_error(role)) { return *error; }
    // Allocate the public membership node before committing any reservations.
    decltype(identified_members_) staged;
    const auto member = staged.emplace(id.value(), model).first;
    // Each index rolls back its own failed insertion. Only undo reservations
    // that this admission acquired before the next step failed.
    if (users_.add(id,user)) {
        throw std::logic_error("User registration invariant violated");
    }
    try {
        if (nicknames_.reserve(id,identity.nickname_value())) {
            throw std::logic_error("Nickname reservation invariant violated");
        }
    } catch (...) {
        (void)users_.remove(id);
        throw;
    }
    if (const auto error = mutate(id, [&](Session& session) { return session.identify(std::move(user),now); })) {
        erase_identity(id);
        return error;
    }
    identified_members_.insert(staged.extract(member));
    model->admission_rank_ = *rank;
    ++users_by_rank_[*rank];
    users_near_limit_.observe(identified_users(), user_capacity(), now);
    return {};
}
MutationResult SessionManager::update_user(SessionId id, User user, TimePoint now) {
    auto* model=mutable_find(id);
    if (!model) { return RegistryError::missing; }
    if (model->phase()!=Phase::identified && model->phase()!=Phase::ready) { return SessionError::invalid_state; }
    if (!model->valid_time(now)) { return SessionError::backwards_time; }
    const auto& identity=user.identity();
    if (!user.valid() || identity.sid()!=model->identity()->sid() || identity.cid()!=model->identity()->cid()) {
        return SessionError::invalid_identity;
    }
    const bool renamed = identity.nickname() != model->identity()->nickname();
    if (renamed) {
        if (model->authentication()) { return SessionError::invalid_identity; }
        if (by_nickname(identity.nickname())) { return RegistryError::duplicate_nickname; }
        // Lifecycle, time and identity gates above match Session::update_user.
        // NickManager commits first; the checked model move below cannot throw.
        if (nicknames_.rename(id, identity.nickname_value())) {
            throw std::logic_error("Nickname rename invariant violated");
        }
    }
    const auto previous = declared_share(*model->user());
    if (const auto error = model->update_user(std::move(user), now)) { return *error; }
    if (model->ready()) {
        update_ready_share(previous, declared_share(*model->user()));
        if (renamed) { ++presence_revision_; }
    }
    return {};
}
MutationResult SessionManager::rename(SessionId id, std::string_view nickname, TimePoint now) {
    const auto* model=find(id);
    if (!model) { return RegistryError::missing; }
    if (model->phase()!=Phase::identified && model->phase()!=Phase::ready) { return SessionError::invalid_state; }
    if (!model->valid_time(now)) { return SessionError::backwards_time; }
    auto checked=Nickname::create(nickname);
    if (!checked) { return SessionError::invalid_identity; }
    auto user=model->user()->with_nickname(std::move(*checked));
    return update_user(id,std::move(*user),now);
}
std::optional<RegistryError> SessionManager::remove(SessionId id, TimePoint now) noexcept {
    const auto found = sessions_.find(id.value());
    if (found == sessions_.end()) { return RegistryError::missing; }
    if (found->second->phase() != Phase::closed) { return RegistryError::not_closed; }
    const auto released_at = std::max(now, found->second->last_mutation());
    const bool had_identity = found->second->user().has_value();
    if (had_identity) { --users_by_rank_[found->second->admission_rank_]; }
    erase_identity(id);
    --statistics_.sessions.total;
    --statistics_.sessions.closed;
    if (found->second->transport() == Transport::adcs) { --adcs_sessions_; }
    sessions_.erase(found);
    sessions_near_limit_.observe(size(), capacity(), released_at);
    if (had_identity) { users_near_limit_.observe(identified_users(), user_capacity(), released_at); }
    return {};
}
std::optional<Snapshot> SessionManager::snapshot(SessionId id) const {
    const auto* model = find(id);
    return model ? std::optional<Snapshot>{model->snapshot()} : std::nullopt;
}
std::vector<Snapshot> SessionManager::page(std::uint64_t after, std::size_t limit) const {
    if (limit == 0 || limit > max_page_size) { throw std::invalid_argument("Invalid session snapshot page size"); }
    std::vector<Snapshot> result;
    result.reserve(std::min(limit, size()));
    for (auto it = sessions_.upper_bound(after); it != sessions_.end() && result.size() < limit; ++it) {
        result.push_back(it->second->snapshot());
    }
    return result;
}
std::vector<SessionId> SessionManager::public_users(std::uint64_t after, std::size_t limit) const {
    if (limit == 0 || limit > max_page_size) { throw std::invalid_argument("Invalid public user page size"); }
    auto identified = identified_members_.upper_bound(after);
    auto ready = ready_members_.upper_bound(after);
    const auto identified_end = identified_members_.end();
    const auto ready_end = ready_members_.end();
    std::vector<SessionId> result;
    if (identified == identified_end && ready == ready_end) { return result; }
    result.reserve(std::min(limit, identified_members_.size() + ready_members_.size()));
    while (result.size() < limit && (identified != identified_end || ready != ready_end)) {
        const bool take_ready = identified == identified_end || (ready != ready_end && ready->first < identified->first);
        auto& next = take_ready ? ready : identified;
        result.push_back(*SessionId::from_value(next->first));
        ++next;
    }
    return result;
}
std::vector<SessionId> SessionManager::ready_users(const std::function<bool(const Session&)>& select) const {
    std::vector<SessionId> result;
    if (!select) { result.reserve(ready_members_.size()); }
    for (const auto& [id, model] : ready_members_) {
        if (!select || select(*model)) { result.push_back(*SessionId::from_value(id)); }
    }
    return result;
}
void SessionManager::export_presence(PresenceDirectory& out) const noexcept {
    out = {};
    for (const auto& entry : ready_members_) {
        const auto& model = *entry.second;
        const auto& sid = model.identity()->sid();
        const auto& nickname = model.identity()->nickname();
        bool bad = sid.size() != 4 || nickname.empty() || nickname.size() > out.users[0].nickname.size();
        for (const char value : sid) {
            const auto byte = static_cast<unsigned char>(value);
            bad = bad || !((byte >= 'A' && byte <= 'Z') || (byte >= '2' && byte <= '7'));
        }
        for (const char value : nickname) {
            const auto byte = static_cast<unsigned char>(value);
            bad = bad || byte < 0x20 || byte == 0x7f;
        }
        if (bad) { out.truncated = true; continue; }
        if (out.count == presence_capacity) { out.truncated = true; return; }
        auto& slot = out.users[out.count];
        slot.session_id = model.id().value();
        std::memcpy(slot.sid.data(), sid.data(), sid.size());
        std::memcpy(slot.nickname.data(), nickname.data(), nickname.size());
        slot.nickname_len = static_cast<std::uint8_t>(nickname.size());
        slot.transport = model.transport();
        const auto authentication = model.authentication();
        slot.role = authentication ? authentication->role : accounts::Role::guest;
        const auto mute = model.chat_mute();
        slot.public_muted = mute.public_chat;
        slot.private_muted = mute.private_chat;
        ++out.count;
    }
}
void SessionManager::record_transition(Phase before, const Session& model) noexcept {
    const auto after = model.phase();
    if (before == after) { return; }
    const auto owner = model.id().value();
    if (after == Phase::ready) {
        ready_members_.insert(identified_members_.extract(owner));
        update_ready_share({}, declared_share(*model.user()));
    } else if (before == Phase::ready) {
        ready_members_.erase(owner);
        update_ready_share(declared_share(*model.user()), {});
    } else if (before == Phase::identified) {
        identified_members_.erase(owner);
    }
    if (before == Phase::ready || after == Phase::ready) { ++presence_revision_; }
    --phase_count(statistics_.sessions, before);
    ++phase_count(statistics_.sessions, after);
    if (after == Phase::ready) {
        increment(statistics_.successful_logins);
        statistics_.peak_online = std::max(statistics_.peak_online, statistics_.online());
        using UnsignedMilliseconds = std::chrono::duration<std::uint64_t, std::milli>;
        const auto& timeline = model.timeline();
        const UnsignedDuration elapsed{ticks_between(timeline.accepted, *timeline.ready)};
        const auto login_ms = std::chrono::duration_cast<UnsignedMilliseconds>(elapsed).count();
        increment(statistics_.login_samples);
        statistics_.login_last_ms = login_ms;
        statistics_.login_max_ms = std::max(statistics_.login_max_ms, login_ms);
    }
    if (after == Phase::closed) { increment(statistics_.completed_sessions); }
}
} // namespace dc24h::users
