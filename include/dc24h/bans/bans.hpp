#pragma once
#include "dc24h/accounts/account.hpp"
#include "dc24h/security/authentication_limits.hpp"
#include <exception>
#include <memory>
#include <map>
#include <array>
#include <unordered_map>
#include <vector>

namespace dc24h::bans {
using Timestamp=accounts::Timestamp;
inline constexpr std::size_t max_active_bans=4096;
enum class Kind { account, cid, ip };
[[nodiscard]] std::string_view kind_key(Kind kind) noexcept;
[[nodiscard]] std::optional<Kind> parse_kind(std::string_view key) noexcept;
[[nodiscard]] std::optional<std::string> canonical_subject(Kind kind,std::string_view text);
[[nodiscard]] std::optional<std::uint64_t> account_subject(std::string_view text) noexcept;
enum class ErrorKind { invalid_input, forbidden, stale, not_found, schema, invalid_record, capacity, conflict, approval_required };
class Error final : public std::exception {
public:
    explicit Error(ErrorKind kind) noexcept : kind_(kind) {}
    [[nodiscard]] ErrorKind kind() const noexcept{return kind_;}
    [[nodiscard]] const char* what() const noexcept override;
private: ErrorKind kind_;
};
struct Record {
    std::uint64_t id{};
    Kind kind{};
    std::string subject,reason;
    Timestamp created_at{};
    std::optional<Timestamp> expires_at;
    std::uint64_t created_by{};
    std::optional<Timestamp> revoked_at;
    std::optional<std::uint64_t> revoked_by;
    std::uint64_t revision{1};
    friend bool operator==(const Record&,const Record&)=default;
};
void validate(const Record& record);
enum class State { permanent, temporary, expired, revoked };
enum class Filter { all, active, permanent, temporary, expired, revoked };
inline constexpr std::uint64_t max_duration_seconds=365ULL*24*60*60;
[[nodiscard]] std::string_view state_key(State state) noexcept;
[[nodiscard]] std::string_view filter_key(Filter filter) noexcept;
[[nodiscard]] std::optional<Filter> parse_filter(std::string_view key) noexcept;
// Derived lifecycle only: expiry never rewrites history or increments revision.
[[nodiscard]] State state_at(const Record& record,Timestamp now) noexcept;
[[nodiscard]] std::optional<Timestamp> seconds_left(const Record& record,Timestamp now) noexcept;
[[nodiscard]] Timestamp expires_after(Timestamp now,std::uint64_t seconds);
[[nodiscard]] bool high_impact(Kind kind, std::string_view subject, std::optional<Timestamp> end, Timestamp now) noexcept;
[[nodiscard]] bool narrower_address(std::string_view current, std::string_view replacement);
struct Rule {
    Kind kind;
    std::string subject;
    std::optional<Timestamp> expires_at;
    std::uint64_t id{}, revision{};
};
enum class Feature { public_chat, private_chat, search };
[[nodiscard]] std::optional<Feature> parse_feature(std::string_view key) noexcept;
struct FeatureRule {
    std::uint64_t account_id;
    Feature feature;
    Timestamp starts_at, ends_at;
    friend bool operator==(const FeatureRule&, const FeatureRule&) = default;
};
struct IpException {
    std::uint64_t ban_id, account_id;
    Timestamp ends_at;
    friend bool operator==(const IpException&, const IpException&) = default;
};
struct Duty {
    std::uint64_t account_id{}, max_seconds{};
    Timestamp starts_at{}, ends_at{};
    std::string channels, scope;
    bool revoked{};
    [[nodiscard]] bool allows(std::string_view channel, std::optional<Kind> ban_kind,
        std::optional<Timestamp> end, Timestamp now) const noexcept;
    friend bool operator==(const Duty&, const Duty&) = default;
};
struct Decision {std::optional<Timestamp> expires_at;};
// Aggregate process-local telemetry, no subjects/reasons/accounts.
struct RefreshStatistics {
    bool enabled{},degraded{};
    std::uint64_t reads{},failures{},applied{},sessions_closed{};
    Timestamp last_success_at{};
};
// Immutable policy snapshot; checks allocate nothing and read no SQL/secrets.
// Expiration is evaluated on each admission. The reactor can replace a snapshot.
class Directory final {
public:
    explicit Directory(const std::vector<Rule>& rules, std::uint64_t policy_revision = 0,
        const std::vector<FeatureRule>& features = {}, const std::vector<IpException>& exceptions = {},
        const std::vector<Duty>& duties = {});
    [[nodiscard]] std::optional<Decision> ip(std::string_view numeric,Timestamp now) const noexcept;
    [[nodiscard]] std::optional<Decision> ip(const security::AuthenticationAddress& address,Timestamp now) const noexcept;
    [[nodiscard]] std::optional<Decision> cid(std::string_view value,Timestamp now) const noexcept;
    [[nodiscard]] std::optional<Decision> account(std::uint64_t id,Timestamp now) const noexcept;
    [[nodiscard]] static Timestamp now() noexcept;
    [[nodiscard]] std::uint64_t policy_revision() const noexcept { return policy_revision_; }
    [[nodiscard]] bool contains(std::uint64_t id, std::uint64_t revision, Timestamp now) const noexcept;
    [[nodiscard]] bool same_enforcement(const Directory& previous) const;
    [[nodiscard]] bool restricted(std::uint64_t account, Feature feature, Timestamp now) const noexcept;
    [[nodiscard]] bool maybe_excepted(const security::AuthenticationAddress& address, Timestamp now) const noexcept;
    [[nodiscard]] bool has_ip_exceptions() const noexcept { return !ip_records_.empty(); }
    [[nodiscard]] bool ip_exception_expired_since(Timestamp previous, Timestamp now) const noexcept;
    [[nodiscard]] std::optional<Decision> ip_for_account(const security::AuthenticationAddress& address,
        std::optional<std::uint64_t> account_id, Timestamp now) const noexcept;
    [[nodiscard]] bool duty_allows(std::uint64_t actor, std::string_view channel, std::optional<Kind> ban_kind,
        std::optional<Timestamp> end, Timestamp now) const noexcept;
    [[nodiscard]] bool operator==(const Directory&) const = default;
private:
    struct Hash {using is_transparent=void;std::size_t operator()(std::string_view s) const noexcept{return std::hash<std::string_view>{}(s);}};
    std::unordered_map<security::AuthenticationAddress,std::optional<Timestamp>,security::AuthenticationAddressHash> ips_;
    // Family + masked address + prefix length; at most 129 lookup probes, no allocations.
    std::map<std::array<unsigned char,18>,std::optional<Timestamp>> networks_;
    std::array<bool,129> v4_prefixes_{},v6_prefixes_{};
    std::unordered_map<std::string,std::optional<Timestamp>,Hash,std::equal_to<>> cids_;
    std::unordered_map<std::uint64_t,std::optional<Timestamp>> accounts_;
    struct Entry {
        std::uint64_t revision;
        std::optional<Timestamp> expiry;
        friend bool operator==(const Entry&, const Entry&) = default;
    };
    std::unordered_map<std::uint64_t, Entry> entries_;
    std::unordered_map<std::uint64_t, std::vector<FeatureRule>> features_;
    struct IpRecord {
        std::array<unsigned char,18> network;
        std::optional<Timestamp> expiry;
        [[nodiscard]] bool matches(const security::AuthenticationAddress& address, Timestamp now) const noexcept;
        friend bool operator==(const IpRecord&, const IpRecord&) = default;
    };
    struct IndexedIpRule {
        std::array<unsigned char,18> network;
        std::uint64_t id;
        std::optional<Timestamp> expiry;
        friend bool operator==(const IndexedIpRule&, const IndexedIpRule&) = default;
    };
    std::map<std::uint64_t, IpRecord> ip_records_;
    std::vector<IndexedIpRule> ip_rules_by_network_;
    std::vector<IpException> exceptions_;
    std::unordered_map<std::uint64_t,Duty> duties_;
    std::uint64_t policy_revision_{};
};
} // namespace dc24h::bans
