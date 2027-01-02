#include "dc24h/search/tokens.hpp"
#include "dc24h/text/public_text.hpp"

#include <algorithm>
#include <limits>
#include <stdexcept>

namespace dc24h::search {
namespace {
bool before(users::SessionId a, std::string_view at, users::SessionId b, std::string_view bt) noexcept {
    return a.value() < b.value() || (a == b && at < bt);
}
} // namespace
bool Tokens::Less::operator()(const Key& a, const Key& b) const noexcept {
    return before(a.owner, a.registration->token, b.owner, b.registration->token);
}
bool Tokens::Less::operator()(const Key& a, const View& b) const noexcept {
    return before(a.owner, a.registration->token, b.owner, b.token);
}
bool Tokens::Less::operator()(const View& a, const Key& b) const noexcept {
    return before(a.owner, a.token, b.owner, b.registration->token);
}
void validate_token_limits(const TokenLimits& limits) {
    if (!limits.total || limits.total > 65535 || !limits.per_owner || limits.per_owner > 64 || limits.per_owner > limits.total ||
        limits.lifetime < std::chrono::seconds{1} || limits.lifetime > std::chrono::hours{1}) {
        throw std::invalid_argument("Invalid search token limits");
    }
}
Tokens::Tokens(const users::SessionManager& sessions, TokenLimits limits, std::uint64_t first_id)
    : sessions_(sessions), limits_(limits), next_id_(first_id) {
    validate_token_limits(limits);
    if (!first_id) { throw std::invalid_argument("Invalid search token ID seed"); }
}
users::TimePoint Tokens::observe(users::TimePoint now) noexcept {
    last_time_ = std::max(now,last_time_); return last_time_;
}
Tokens::Entries::iterator Tokens::erase(Entries::iterator it) noexcept {
    it->first.registration->active = false;
    const auto& entry = *it->second;
    if (entry.previous) { entry.previous->next = entry.next; }
    else { first_expiring_ = entry.next; }
    if (entry.next) { entry.next->previous = entry.previous; }
    else { last_expiring_ = entry.previous; }
    return entries_.erase(it);
}
std::size_t Tokens::expire(users::TimePoint now) noexcept {
    now = observe(now); std::size_t count = 0;
    while (first_expiring_ && first_expiring_->search.expires <= now) {
        (void)erase(first_expiring_->position);
        ++count;
    }
    return count;
}
std::size_t Tokens::forget(users::SessionId owner) noexcept {
    auto it = entries_.lower_bound(View{owner,{}}); std::size_t count = 0;
    while (it != entries_.end() && it->first.owner == owner) { it = erase(it); ++count; }
    return count;
}
std::size_t Tokens::prune(users::TimePoint now) noexcept {
    auto count = expire(now);
    // Activation only adds ready owners. After a sweep, another readiness
    // check is needed only when the session registry's presence changes.
    const auto revision = sessions_.presence_revision();
    if (pruned_presence_revision_ == revision) { return count; }
    for (auto it = entries_.begin(); it != entries_.end();) {
        const auto* model = sessions_.find(it->first.owner);
        if (!model || !model->ready()) { it = erase(it); ++count; }
        else { ++it; }
    }
    pruned_presence_revision_ = revision;
    return count;
}
std::variant<TokenHandle, TokenError> Tokens::activate(users::SessionId owner, std::string_view token, users::TimePoint now) {
    const auto* model = sessions_.find(owner);
    if (!model) { return TokenError::missing_owner; }
    if (!model->ready()) { return TokenError::owner_not_ready; }
    if (token.empty() || token.size() > max_token_bytes || !text::valid_public_text(token)) { return TokenError::invalid_token; }
    const auto admission = admit(owner, token, now);
    if (const auto* error = std::get_if<TokenError>(&admission)) { return *error; }
    return insert(std::get<ActiveSearch>(admission), token);
}
std::variant<ActiveSearch, TokenError> Tokens::admit(users::SessionId owner, std::string_view token, users::TimePoint now) noexcept {
    (void)expire(now); now = last_time_;
    if (entries_.find(View{owner,token}) != entries_.end()) { return TokenError::duplicate_token; }
    if (entries_.size() == limits_.total) { (void)prune(now); }
    if (entries_.size() == limits_.total) { return TokenError::total_limit; }
    std::size_t owned = 0;
    for (auto it = entries_.lower_bound(View{owner,{}}); it != entries_.end() && it->first.owner == owner; ++it) { ++owned; }
    if (owned == limits_.per_owner) { return TokenError::owner_limit; }
    if (exhausted_) { return TokenError::id_exhausted; }
    const auto lifetime = std::chrono::duration_cast<users::Clock::duration>(limits_.lifetime);
    const auto end = now > users::TimePoint::max()-lifetime ? users::TimePoint::max() : now+lifetime;
    if (end <= now) { return TokenError::time_exhausted; }
    return ActiveSearch{next_id_, owner, end};
}
std::variant<TokenHandle, TokenError> Tokens::insert(const ActiveSearch& search, std::string_view token) {
    TokenHandle handle(domain_, search, token);
    auto entry = std::make_unique<Entry>(Entry{search});
    const auto [it, inserted] = entries_.try_emplace(Key{search.owner, handle.registration_}, std::move(entry));
    if (!inserted) { return TokenError::duplicate_token; }

    // admit() clamps backward clock jumps and uses a fixed lifetime, so
    // new deadlines are ordered even when expirations tie or saturate.
    auto* const inserted_entry = it->second.get();
    inserted_entry->position = it;
    inserted_entry->previous = last_expiring_;
    if (last_expiring_) { last_expiring_->next = inserted_entry; }
    else { first_expiring_ = inserted_entry; }
    last_expiring_ = inserted_entry;
    // No allocation remains after both indexes commit; failures consume no ID.
    if (next_id_ == std::numeric_limits<std::uint64_t>::max()) { exhausted_ = true; }
    else { ++next_id_; }
    return std::variant<TokenHandle, TokenError>{std::in_place_type<TokenHandle>,std::move(handle)};
}
std::optional<ActiveSearch> Tokens::find(users::SessionId owner, std::string_view token, users::TimePoint now) noexcept {
    (void)expire(now);
    const auto* model = sessions_.find(owner);
    if (!model || !model->ready()) { (void)forget(owner); return {}; }
    if (token.empty() || token.size() > max_token_bytes) { return {}; }
    const auto it = entries_.find(View{owner,token});
    return it == entries_.end() ? std::optional<ActiveSearch>{} : it->second->search;
}
std::optional<TokenHandle> Tokens::existing(users::SessionId owner, std::string_view token) const noexcept {
    const auto it = entries_.find(View{owner, token});
    if (it == entries_.end()) { return {}; }
    return TokenHandle(domain_, it->second->search, it->first.registration);
}

bool Tokens::active(const TokenHandle& handle, users::TimePoint now) noexcept {
    if (handle.domain_ != domain_) { return false; }
    (void)expire(now);
    const auto owner = handle.search_.owner;
    const auto* model = sessions_.find(owner);
    if (!model || !model->ready()) { (void)forget(owner); return false; }
    return handle.registration_->active;
}
bool Tokens::registered(const TokenHandle& handle) const noexcept {
    return handle.domain_ == domain_ && handle.registration_->active;
}
bool Tokens::cancel(const TokenHandle& handle) noexcept {
    if (handle.domain_ != domain_) { return false; }
    const auto it = entries_.find(View{handle.search_.owner, handle.token()});
    if (it == entries_.end() || it->first.registration != handle.registration_) { return false; }
    (void)erase(it); return true;
}
} // namespace dc24h::search
