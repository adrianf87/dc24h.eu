#pragma once
#include "dc24h/bans/bans.hpp"
#include "dc24h/accounts/repository.hpp"
#include <span>
namespace dc24h::bans {
class Repository final {
public:
    static constexpr std::size_t page_size = 16;
    explicit Repository(database::Connection& connection) noexcept:connection_(connection){}
    void require_schema();
    [[nodiscard]] std::optional<Record> find(std::uint64_t id);
    [[nodiscard]] std::vector<Record> list(std::uint64_t after=0,Filter filter=Filter::all,
        Timestamp now=Directory::now(),std::size_t limit=page_size);
    [[nodiscard]] std::shared_ptr<const Directory> load(Timestamp now);
    // Ban mutations serialize under the catalog lock and append audit in the
    // same transaction. The audit ID orders revisions of the whole policy.
    [[nodiscard]] std::uint64_t policy_revision(std::optional<std::uint64_t> ban_id = {});
    [[nodiscard]] std::vector<Record> overlaps(const Record& record, Timestamp now);
    [[nodiscard]] std::optional<Duty> duty(std::uint64_t actor, bool lock = false);
private:
    database::Connection& connection_;
};
struct RequestKey { std::string_view operation_id, intent; };
struct Proposal {
    Kind kind;
    std::string_view subject, reason;
    std::optional<Timestamp> expires_at;
};
inline constexpr std::size_t max_ban_batch = 5;
// Trusted synchronous stopped-hub maintenance; no replay or credential retention.
class Service final {
public:
    enum class Session { adc, webadmin };
    explicit Service(database::Connection& connection) noexcept:connection_(connection){}
    [[nodiscard]] Record create(const accounts::StoredAccount& actor,std::string_view proof,Kind kind,
        std::string_view subject,std::string_view reason,std::optional<Timestamp> expires,Timestamp now);
    [[nodiscard]] Record revoke(const accounts::StoredAccount& actor,std::string_view proof,const Record& expected,Timestamp now);
    // Called after authenticating the actor in ADC or WebAdmin. Recheck the
    // active account and its corresponding credential under lock.
    [[nodiscard]] Record create_authenticated(const accounts::StoredAccount& actor,Kind kind,
        std::string_view subject,std::string_view reason,std::optional<Timestamp> expires,Timestamp now,
        Session session = Session::adc, RequestKey key = {});
    [[nodiscard]] Record revoke_authenticated(const accounts::StoredAccount& actor,const Record& expected,Timestamp now,
        Session session = Session::adc, RequestKey key = {});
    [[nodiscard]] std::optional<Record> request_result(std::uint64_t actor, RequestKey key);
    [[nodiscard]] std::vector<Record> request_results(std::uint64_t actor, RequestKey key);
    [[nodiscard]] std::vector<Record> change_authenticated(const accounts::StoredAccount& actor,
        std::span<const Proposal> proposals, std::optional<Record> previous, Timestamp now,
        RequestKey key, const std::optional<accounts::StoredAccount>& reviewer = {});
private:
    [[nodiscard]] Record create_impl(const accounts::StoredAccount& actor,std::optional<std::string_view> proof,Kind kind,
        std::string_view subject,std::string_view reason,std::optional<Timestamp> expires,Timestamp now,
        Session session = Session::adc, RequestKey key = {});
    [[nodiscard]] std::vector<Record> perform(const accounts::StoredAccount& actor, std::optional<std::string_view> proof,
        std::vector<Record> candidates, std::optional<Record> previous, Timestamp now, Session session = Session::adc,
        RequestKey key = {}, const std::optional<accounts::StoredAccount>& reviewer = {});
    database::Connection& connection_;
};
}
