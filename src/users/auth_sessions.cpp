#include "dc24h/users/session_manager.hpp"
#include "dc24h/security/roles.hpp"

#include <algorithm>
#include <stdexcept>

namespace dc24h::users {
Result Session::mark_authenticated_ready(accounts::AccountId account, TimePoint now, accounts::Role role) noexcept {
    if (!accounts::account_role(role) || role == accounts::Role::pinger) { return SessionError::invalid_role; }
    if (const auto error = mark_ready(now)) { return error; }
    authentication_ = AuthSession{id_,account,transport_,now,role};
    return {};
}
MutationResult SessionManager::mark_authenticated_ready(SessionId id, accounts::AccountId account, TimePoint now, accounts::Role role) noexcept {
    return mutate(id, [=, this](Session& model) -> MutationResult {
        const auto rank = security::role_rank(role);
        if (!rank || role == accounts::Role::guest) { return SessionError::invalid_role; }
        const auto previous = model.admission_rank_;
        // Callers that supply the role at identification already hold its slot.
        // Older callers first identify as Guest and bind the role here.
        if (previous != *rank && model.phase() == Phase::identified && model.valid_time(now)) {
            if (previous != 0) { return SessionError::invalid_role; }
            if (rank_full(*rank)) { return RegistryError::role_capacity_reached; }
        }
        if (const auto error = model.mark_authenticated_ready(account, now, role)) { return *error; }
        if (previous != *rank) {
            --users_by_rank_[previous];
            ++users_by_rank_[*rank];
            model.admission_rank_ = *rank;
        }
        return {};
    });
}
MutationResult SessionManager::validate_role_change(const Session* model, std::optional<unsigned> rank,
    TimePoint now) noexcept {
    if (!model) { return RegistryError::missing; }
    if (!model->ready() || !model->authentication_) { return SessionError::invalid_state; }
    if (!model->valid_time(now)) { return SessionError::backwards_time; }
    if (!rank || *rank == 0) { return SessionError::invalid_role; }
    return {};
}

void SessionManager::apply_role_change(Session& model, accounts::Role role, unsigned rank, TimePoint now) noexcept {
    --users_by_rank_[model.admission_rank_];
    ++users_by_rank_[rank];
    model.admission_rank_ = rank;
    model.authentication_->role = role;
    model.last_ = now;
    ++presence_revision_;
}

MutationResult SessionManager::update_authenticated_role(SessionId id, accounts::Role role, TimePoint now) noexcept {
    auto* model = mutable_find(id);
    const auto rank = security::role_rank(role);
    if (auto error = validate_role_change(model, rank, now)) { return error; }
    if (model->admission_rank_ == *rank) { return {}; }
    if (rank_full(*rank)) { return RegistryError::role_capacity_reached; }
    apply_role_change(*model, role, *rank, now);
    return {};
}

void SessionManager::update_authenticated_roles(std::span<AuthenticatedRoleChange> changes) {
    if (changes.empty()) { return; }
    if (changes.size() == 1) {
        auto& change = changes.front();
        change.error = update_authenticated_role(change.session, change.role, change.time);
        return;
    }
    if (std::ranges::adjacent_find(changes, [](const auto& first, const auto& second) {
        return first.session.value() >= second.session.value();
    }) != changes.end()) {
        throw std::invalid_argument("Role changes require unique, ordered session IDs");
    }

    constexpr auto rank_count = accounts::role_catalog.size();
    struct Move {
        Session* session;
        AuthenticatedRoleChange* request;
    };
    std::array<std::array<std::vector<Move>, rank_count>, rank_count> incoming;
    // Keep the oldest lifetime at the back to remove accepted requests in constant time.
    for (auto it = changes.rbegin(); it != changes.rend(); ++it) {
        auto* session = mutable_find(it->session);
        const auto rank = security::role_rank(it->role);
        it->error = validate_role_change(session, rank, it->time);
        if (it->error || session->admission_rank_ == *rank) { continue; }
        incoming[*rank][session->admission_rank_].push_back({session, &*it});
        it->error = RegistryError::role_capacity_reached;
    }
    const auto accept = [&](unsigned source, unsigned target) noexcept {
        auto& queue = incoming[target][source];
        const auto move = queue.back();
        queue.pop_back();
        apply_role_change(*move.session, move.request->role, target, move.request->time);
        move.request->error.reset();
    };

    // A move into a free slot may make another role available. Failed moves
    // stay in their original pools, including after the adapter closes them.
    bool moved;
    do {
        moved = false;
        for (unsigned target = 0; target < rank_count; ++target) {
            while (!rank_full(target)) {
                std::optional<unsigned> oldest;
                for (unsigned source = 0; source < rank_count; ++source) {
                    if (!incoming[target][source].empty() && (!oldest ||
                        incoming[target][source].back().request->session.value() <
                        incoming[target][*oldest].back().request->session.value())) {
                        oldest = source;
                    }
                }
                if (!oldest) { break; }
                accept(*oldest, target);
                moved = true;
            }
        }
    } while (moved);

    // A closed path exchanges reservations without changing occupancy. A
    // role already above its cap after a live reduction cannot receive a move.
    std::array<bool, rank_count> can_exchange{};
    for (std::size_t rank = 0; rank < rank_count; ++rank) {
        const auto maximum = limits_.max_users_by_rank[rank];
        can_exchange[rank] = maximum == 0 || users_by_rank_[rank] <= maximum;
    }
    enum class Visit { fresh, active, finished };
    std::array<Visit, rank_count> visited{};
    std::array<unsigned, rank_count> next{};
    const auto find_cycle = [&](auto&& visit, unsigned source) -> std::optional<unsigned> {
        visited[source] = Visit::active;
        for (unsigned target = 0; target < rank_count; ++target) {
            if (!can_exchange[target] || incoming[target][source].empty() || visited[target] == Visit::finished) {
                continue;
            }
            next[source] = target;
            if (visited[target] == Visit::active) { return target; }
            if (const auto start = visit(visit, target)) { return start; }
        }
        visited[source] = Visit::finished;
        return {};
    };
    for (;;) {
        visited.fill(Visit::fresh);
        std::optional<unsigned> cycle;
        for (unsigned source = 0; source < rank_count && !cycle; ++source) {
            if (can_exchange[source] && visited[source] == Visit::fresh) { cycle = find_cycle(find_cycle, source); }
        }
        if (!cycle) { break; }
        auto source = *cycle;
        do {
            const auto target = next[source];
            accept(source, target);
            source = target;
        } while (source != *cycle);
    }
}

std::optional<AuthSession> SessionManager::authenticated(SessionId id) const noexcept {
    const auto* model = find(id);
    return model && model->ready() ? model->authentication() : std::nullopt;
}
std::vector<AuthSession> SessionManager::authenticated_page(accounts::AccountId account,
    std::uint64_t after, std::size_t limit) const {
    if (limit == 0 || limit > max_page_size) { throw std::invalid_argument("Invalid authenticated session page size"); }
    std::vector<AuthSession> result;
    result.reserve(std::min(limit,size()));
    for (auto it = sessions_.upper_bound(after); it != sessions_.end() && result.size() < limit; ++it) {
        const auto auth = it->second->authentication();
        if (it->second->ready() && auth && auth->account_id == account) { result.push_back(*auth); }
    }
    return result;
}
} // namespace dc24h::users
