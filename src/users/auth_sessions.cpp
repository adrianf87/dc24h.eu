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
MutationResult SessionManager::update_authenticated_role(SessionId id, accounts::Role role, TimePoint now) noexcept {
    auto* model = mutable_find(id);
    if (!model) { return RegistryError::missing; }
    if (!model->ready() || !model->authentication_) { return SessionError::invalid_state; }
    if (!model->valid_time(now)) { return SessionError::backwards_time; }
    const auto rank = security::role_rank(role);
    if (!rank || role == accounts::Role::guest) { return SessionError::invalid_role; }
    const auto previous = model->admission_rank_;
    if (previous == *rank) { return {}; }
    if (rank_full(*rank)) { return RegistryError::role_capacity_reached; }
    --users_by_rank_[previous];
    ++users_by_rank_[*rank];
    model->admission_rank_ = *rank;
    model->authentication_->role = role;
    model->last_ = now;
    ++presence_revision_;
    return {};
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
