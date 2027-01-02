#pragma once

#include "dc24h/search/query.hpp"
#include "dc24h/search/features.hpp"
#include "dc24h/users/session_manager.hpp"

#include <chrono>
#include <map>
#include <memory>
#include <string_view>
#include <utility>

namespace dc24h::search {
struct TokenLimits {
    std::size_t total{4096}, per_owner{8};
    std::chrono::seconds lifetime{60};
};
void validate_token_limits(const TokenLimits& limits);
enum class TokenError { missing_token, invalid_token, missing_owner, owner_not_ready, duplicate_token,
                        total_limit, owner_limit, id_exhausted, time_exhausted, inactive_search };
struct ActiveSearch {
    std::uint64_t id; // Local nonzero generation; never a credential or global ID.
    users::SessionId owner;
    users::TimePoint expires;
    friend bool operator==(const ActiveSearch&, const ActiveSearch&) = default;
};
namespace detail { struct TokenDomain final {}; }
class TokenHandle final {
public:
    [[nodiscard]] const ActiveSearch& search() const noexcept { return search_; }
    [[nodiscard]] std::string_view token() const noexcept {
        return registration_ ? std::string_view(registration_->token) : std::string_view{};
    }
private:
    friend class Tokens;
    friend class Core;
    struct FeatureBranch {
        std::vector<std::string> extensions;
        FeatureFilter features;
    };
    struct FeatureSearch {
        QueryData common_query;
        std::vector<std::string> extra_fields;
        std::vector<FeatureBranch> branches;
        bool queued{};
    };
    struct Registration {
        explicit Registration(std::string_view value) : token(value) {}
        const std::string token;
        std::unique_ptr<FeatureSearch> feature_search;
        bool active{true};
    };
    TokenHandle(std::shared_ptr<const detail::TokenDomain> domain, ActiveSearch search, std::string_view token)
        : domain_(std::move(domain)), search_(search), registration_(std::make_shared<Registration>(token)) {}
    TokenHandle(std::shared_ptr<const detail::TokenDomain> domain, ActiveSearch search,
                std::shared_ptr<Registration> registration) noexcept
        : domain_(std::move(domain)), search_(search), registration_(std::move(registration)) {}
    std::shared_ptr<const detail::TokenDomain> domain_;
    ActiveSearch search_;
    std::shared_ptr<Registration> registration_;
};
// Owner-thread registry, borrowing SessionManager. Feature partitions retain
// their bounded comparison fields for the token's lifetime. Handles own their
// registration and do not cancel on destruction.
class Tokens final {
public:
    // first_id seeds a fresh domain's ID stream; exhaustion never wraps/reuses.
    explicit Tokens(const users::SessionManager& sessions, TokenLimits limits = {}, std::uint64_t first_id = 1);
    Tokens(const Tokens&) = delete;
    Tokens& operator=(const Tokens&) = delete;
    Tokens(Tokens&&) = delete;
    Tokens& operator=(Tokens&&) = delete;
    [[nodiscard]] std::variant<TokenHandle, TokenError> activate(users::SessionId owner, std::string_view token, users::TimePoint now);
    // Exact session-lifetime + decoded-token lookup; no Unicode/case rewriting.
    // Lookup, cancellation and maintenance never allocate or throw.
    [[nodiscard]] std::optional<ActiveSearch> find(users::SessionId owner, std::string_view token, users::TimePoint now) noexcept;
    [[nodiscard]] bool active(const TokenHandle& handle, users::TimePoint now) noexcept;
    [[nodiscard]] bool cancel(const TokenHandle& handle) noexcept;
    std::size_t forget(users::SessionId owner) noexcept;
    // Reap due records in deadline order without looking up their keys again.
    std::size_t expire(users::TimePoint now) noexcept;
    std::size_t prune(users::TimePoint now) noexcept;
    // Stored entries, possibly awaiting cleanup after a session closes.
    [[nodiscard]] std::size_t size() const noexcept { return entries_.size(); }
private:
    friend class Core;
    struct Key { users::SessionId owner; std::shared_ptr<TokenHandle::Registration> registration; };
    struct View { users::SessionId owner; std::string_view token; };
    struct Less {
        using is_transparent = void;
        bool operator()(const Key& a, const Key& b) const noexcept;
        bool operator()(const Key& a, const View& b) const noexcept;
        bool operator()(const View& a, const Key& b) const noexcept;
    };
    struct Entry;
    using Entries = std::map<Key, std::unique_ptr<Entry>, Less>;
    struct Entry {
        ActiveSearch search;
        Entries::iterator position{};
        Entry* previous{};
        Entry* next{};
    };
    // Both calls run on the owner thread. The owner and token have already
    // been validated and no registration can intervene between them.
    [[nodiscard]] std::variant<ActiveSearch, TokenError> admit(
        users::SessionId owner, std::string_view token, users::TimePoint now) noexcept;
    [[nodiscard]] std::variant<TokenHandle, TokenError> insert(const ActiveSearch& search, std::string_view token);
    [[nodiscard]] std::optional<TokenHandle> existing(users::SessionId owner, std::string_view token) const noexcept;
    // Dispatch has already validated time and owner. An intervening removal
    // marks this exact registration inactive even when its wire token is reused.
    [[nodiscard]] bool registered(const TokenHandle& handle) const noexcept;
    [[nodiscard]] users::TimePoint observe(users::TimePoint now) noexcept;
    Entries::iterator erase(Entries::iterator it) noexcept;
    const users::SessionManager& sessions_;
    TokenLimits limits_;
    std::uint64_t next_id_;
    bool exhausted_{false};
    users::TimePoint last_time_{users::TimePoint::min()};
    std::optional<std::uint64_t> pruned_presence_revision_;
    const std::shared_ptr<const detail::TokenDomain> domain_{std::make_shared<const detail::TokenDomain>()};
    Entries entries_;
    // The map owns entries. These links order them by nondecreasing expiry.
    Entry* first_expiring_{};
    Entry* last_expiring_{};
};
} // namespace dc24h::search
