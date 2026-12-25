#pragma once
#include "dc24h/bans/bans.hpp"
#include "dc24h/accounts/repository.hpp"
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
private:
    database::Connection& connection_;
};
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
        std::string_view subject,std::string_view reason,std::optional<Timestamp> expires,Timestamp now,Session session = Session::adc);
    [[nodiscard]] Record revoke_authenticated(const accounts::StoredAccount& actor,const Record& expected,Timestamp now,
        Session session = Session::adc);
private:
    [[nodiscard]] Record create_impl(const accounts::StoredAccount& actor,std::optional<std::string_view> proof,Kind kind,
        std::string_view subject,std::string_view reason,std::optional<Timestamp> expires,Timestamp now,Session session = Session::adc);
    [[nodiscard]] Record perform(const accounts::StoredAccount& actor,std::optional<std::string_view> proof,Record candidate,
        bool revoke,Timestamp now,Session session = Session::adc);
    database::Connection& connection_;
};
}
