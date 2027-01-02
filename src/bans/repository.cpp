#include "dc24h/bans/repository.hpp"
#include "dc24h/audit/repository.hpp"
#include "dc24h/accounts/registration.hpp"
#include "dc24h/security/moderation.hpp"
#include "dc24h/admin/moderation_reason.hpp"
#include "registration_internal.hpp"
#include <openssl/crypto.h>
#include <openssl/sha.h>
#include <algorithm>
#include <array>
#include <charconv>
#include <limits>
#include <type_traits>

namespace dc24h::bans {
namespace {
constexpr std::string_view columns="id,kind,subject,reason,created_at,expires_at,created_by,revoked_at,revoked_by,revision";
[[noreturn]] void fail(ErrorKind kind){throw Error(kind);}
template<class... T> database::Parameters params(T&&... values){database::Parameters p;p.reserve(sizeof...(T));(p.emplace_back(std::forward<T>(values)),...);return p;}
std::uint64_t number(const database::Cell& cell,bool zero=false){
    std::uint64_t n{};if(!cell){fail(ErrorKind::invalid_record);}const auto [end,error]=std::from_chars(cell->data(),cell->data()+cell->size(),n);
    if(error!=std::errc{}||end!=cell->data()+cell->size()||std::to_string(n)!=*cell||(!zero&&!n)||n>std::uint64_t(std::numeric_limits<std::int64_t>::max())){fail(ErrorKind::invalid_record);}return n;
}
Record decode(const database::Row& row){
    if(row.size()!=10||!row[1]||!row[2]||!row[3]){fail(ErrorKind::invalid_record);}const auto kind=parse_kind(*row[1]);if(!kind){fail(ErrorKind::invalid_record);}
    Record r{number(row[0]),*kind,*row[2],*row[3],static_cast<Timestamp>(number(row[4],true)),{},number(row[6]),{},{},number(row[9])};
    if(row[5]){r.expires_at=static_cast<Timestamp>(number(row[5]));}if(row[7]){r.revoked_at=static_cast<Timestamp>(number(row[7],true));}if(row[8]){r.revoked_by=number(row[8]);}validate(r);return r;
}
struct Erase {database::Result& result;~Erase(){for(auto& row:result.rows){for(auto& cell:row){if(cell){OPENSSL_cleanse(cell->data(),cell->size());}}}}};
std::string lock_name(database::Connection& c){
    const auto db=c.scalar("SELECT DATABASE()");if(!db){fail(ErrorKind::schema);}unsigned char hash[SHA256_DIGEST_LENGTH];SHA256(reinterpret_cast<const unsigned char*>(db->data()),db->size(),hash);
    constexpr char hex[]="0123456789abcdef";std::string name="dc24h:bans:";for(unsigned i=0;i<24;++i){name+=hex[hash[i]>>4];name+=hex[hash[i]&15];}return name;
}
struct Unlock {database::Connection& c;const std::string& name;~Unlock(){try{(void)c.scalar("SELECT RELEASE_LOCK(?)",{name});}catch(...){}}};
security::ModerationOperation ban_operation(Kind kind) noexcept {
    switch(kind){
    case Kind::account:return security::ModerationOperation::ban_account;
    case Kind::cid:return security::ModerationOperation::ban_cid;
    case Kind::ip:return security::ModerationOperation::ban_address;
    }
    return static_cast<security::ModerationOperation>(255);
}
security::ModerationSubject ban_subject(Kind kind) noexcept {
    switch(kind){
    case Kind::account:return security::ModerationSubject::account;
    case Kind::cid:return security::ModerationSubject::cid;
    case Kind::ip:return security::ModerationSubject::address;
    }
    return static_cast<security::ModerationSubject>(255);
}
Duty decode_duty(const database::Row& row) {
    if (row.size() != 7 || !row[4] || !row[5]) { fail(ErrorKind::invalid_record); }
    return {number(row[0]),number(row[3],true),static_cast<Timestamp>(number(row[1],true)),
        static_cast<Timestamp>(number(row[2])),*row[4],*row[5],row[6].has_value()};
}
void queue_notice(database::Connection& connection, const Record& record, Timestamp at) {
    if (record.kind != Kind::account) { return; }
    (void)connection.execute_prepared(
        "INSERT INTO dc24h_moderation_mail(account_id,ban_id,ban_revision,created_at) "
        "SELECT account_id,?,?,? FROM dc24h_moderation_mail_preferences WHERE account_id=? AND enabled=1",
        params(record.id,record.revision,at,*account_subject(record.subject)));
}
constexpr std::string_view duty_columns = "account_id,starts_at,ends_at,max_seconds,channels,scope,revoked_at";
}
#include "repository_persistence.inc"

Record Service::create_authenticated(const accounts::StoredAccount& actor, Kind kind, std::string_view subject,
    std::string_view reason, std::optional<Timestamp> expires, Timestamp now, Session session, RequestKey key) {
    return create_impl(actor, std::nullopt, kind, subject, reason, expires, now, session, key);
}

Record Service::create_impl(const accounts::StoredAccount& actor, std::optional<std::string_view> proof, Kind kind,
    std::string_view subject, std::string_view reason, std::optional<Timestamp> expires, Timestamp now, Session session, RequestKey key) {
    std::vector<Record> candidates{candidate_for(actor.account.id().value(), {kind, subject, reason, expires}, now)};
    return std::move(perform(actor, proof, std::move(candidates), {}, now, session, key).front());
}

Record Service::revoke(const accounts::StoredAccount& actor, std::string_view proof, const Record& expected, Timestamp now) {
    validate(expected);
    return std::move(perform(actor, proof, {}, expected, now).front());
}

Record Service::revoke_authenticated(const accounts::StoredAccount& actor, const Record& expected, Timestamp now,
    Session session, RequestKey key) {
    validate(expected);
    return std::move(perform(actor, std::nullopt, {}, expected, now, session, key).front());
}

std::vector<Record> Service::change_authenticated(const accounts::StoredAccount& actor, std::span<const Proposal> proposals,
    std::optional<Record> previous, Timestamp now, RequestKey key, const std::optional<accounts::StoredAccount>& reviewer) {
    if (proposals.empty() || proposals.size() > max_ban_batch || (previous && proposals.size() != 1)) {
        fail(ErrorKind::invalid_input);
    }
    if (previous) { validate(*previous); }
    std::vector<Record> candidates;
    for (const auto& proposal : proposals) {
        auto record = candidate_for(actor.account.id().value(), proposal, now);
        if (std::ranges::any_of(candidates, [&](const Record& other) {
                return other.kind == record.kind && other.subject == record.subject;
            })) { fail(ErrorKind::invalid_input); }
        candidates.push_back(std::move(record));
    }
    return perform(actor, {}, std::move(candidates), std::move(previous), now, Session::webadmin, key, reviewer);
}

std::vector<Record> Service::request_results(std::uint64_t actor, RequestKey key) {
    if (key.operation_id.empty()) { return {}; }
    if (!admin::moderation_operation_id(key.operation_id) || key.intent.size() > 1024) { fail(ErrorKind::invalid_input); }
    // Read every record in the receipt in the same InnoDB read view.
    auto request = connection_.query(
        "SELECT " + std::string(columns) + ",r.intent FROM dc24h_ban_requests r "
        "LEFT JOIN dc24h_bans b ON b.id=r.ban_id WHERE r.actor_id=? AND r.operation_id=? ORDER BY r.position",
        params(actor, std::string(key.operation_id)), {max_ban_batch,11,1024,8192});
    std::vector<Record> records;
    records.reserve(request.rows.size());
    for (auto& row : request.rows) {
        if (!key.intent.empty() && row.back() != key.intent) { fail(ErrorKind::conflict); }
        row.pop_back();
        records.push_back(decode(row));
    }
    return records;
}

std::optional<Record> Service::request_result(std::uint64_t actor, RequestKey key) {
    auto results = request_results(actor, key);
    return results.empty() ? std::nullopt : std::optional<Record>{std::move(results.front())};
}

std::vector<Record> Service::perform(const accounts::StoredAccount& actor, std::optional<std::string_view> proof,
    std::vector<Record> candidates, std::optional<Record> previous, Timestamp now, Session session, RequestKey key,
    const std::optional<accounts::StoredAccount>& reviewer) {
    using namespace accounts;
    constexpr auto max_id = std::uint64_t(std::numeric_limits<std::int64_t>::max());
    const auto actor_id = actor.account.id().value();
    if (!actor.account.valid() || !actor.revision || actor.revision >= max_id ||
        now < actor.account.times().updated_at || now < 0 || now > max_timestamp) { fail(ErrorKind::invalid_input); }
    if (actor.account.status() != Status::active ||
        (reviewer && (reviewer->account.id() == actor.account.id() || reviewer->account.status() != Status::active))) {
        fail(ErrorKind::forbidden);
    }
    if (previous && (previous->revoked_at || now < previous->created_at || previous->revision >= max_id)) {
        fail(ErrorKind::stale);
    }
    if (proof) { detail::validate_password(*proof); }
    Repository(connection_).require_schema();
    audit::Repository audit(connection_);
    try { audit.require_schema(); } catch (const audit::Error&) { fail(ErrorKind::schema); }

    AccountRepository accounts(connection_);
    accounts.require_schema();
    const bool web_credential = proof.has_value() || session == Session::webadmin;
    if (web_credential) { RegistrationService(connection_).require_credentials_schema(); }
    if (accounts.find_by_id(actor.account.id()) != actor ||
        (reviewer && accounts.find_by_id(reviewer->account.id()) != reviewer)) { fail(ErrorKind::stale); }

    std::map<std::uint64_t, StoredAccount> locked;
    locked.emplace(actor_id, actor);
    if (reviewer) { locked.emplace(reviewer->account.id().value(), *reviewer); }
    const auto account = [&](std::uint64_t id) -> const StoredAccount& {
        if (const auto found = locked.find(id); found != locked.end()) { return found->second; }
        auto snapshot = accounts.find_by_id(*AccountId::from_value(id));
        if (!snapshot) { fail(ErrorKind::not_found); }
        return locked.emplace(id, std::move(*snapshot)).first->second;
    };
    const auto cid_owner = [&](const std::string& cid, bool write_lock) -> std::optional<std::uint64_t> {
        const auto rows = connection_.query(
            write_lock ? "SELECT account_id FROM dc24h_account_identities WHERE cid=? FOR UPDATE" :
                         "SELECT account_id FROM dc24h_account_identities WHERE cid=?",
            params(cid), {1,1,32,64});
        return rows.rows.empty() ? std::nullopt : std::optional{number(rows.rows.front()[0])};
    };
    std::map<std::string, std::optional<std::uint64_t>> identity_bindings;
    const auto authorize = [&](const Record& record, bool revoke) {
        const auto operation = revoke ? security::ModerationOperation::revoke_ban : ban_operation(record.kind);
        security::ModerationTarget target;
        target.subject = ban_subject(record.kind);
        std::optional<std::uint64_t> target_id;
        if (record.kind == Kind::account) { target_id = account_subject(record.subject); }
        if (record.kind == Kind::cid) {
            target_id = cid_owner(record.subject, false);
            const auto [captured, inserted] = identity_bindings.emplace(record.subject, target_id);
            if (!inserted && captured->second != target_id) { fail(ErrorKind::stale); }
        }
        if (target_id) {
            target.role = account(*target_id).account.role();
            target.account_bound = true;
        }
        const auto allowed = [&](const StoredAccount& staff) {
            const auto staff_id = staff.account.id().value();
            target.same_actor = target_id == staff_id;
            if (revoke) {
                target.actor_is_creator = record.created_by == staff_id;
                target.creator_role = target.actor_is_creator ? std::nullopt :
                    std::optional{account(record.created_by).account.role()};
            }
            return security::moderate(operation, {staff.account.role()}, target).refusal == security::ModerationRefusal::none;
        };
        if (!allowed(actor) || (reviewer && !allowed(*reviewer))) { fail(ErrorKind::forbidden); }
    };
    if (previous) { authorize(*previous, true); }
    for (const auto& record : candidates) { authorize(record, false); }

    const std::string credential_query = web_credential ?
        "SELECT verifier,created_at FROM dc24h_account_credentials WHERE account_id=?" :
        "SELECT created_at FROM dc24h_account_adc_credentials WHERE account_id=?";
    auto captured = connection_.query(credential_query, params(actor_id), {1,2,192,256});
    Erase erase{captured};
    if (captured.rows.size() != 1 || captured.rows[0].size() != (web_credential ? 2U : 1U) || !captured.rows[0].back()) {
        fail(ErrorKind::forbidden);
    }
    const auto credential_time = number(captured.rows[0].back(), true);
    if (credential_time < std::uint64_t(actor.account.times().created_at) ||
        credential_time > std::uint64_t(web_credential ? actor.account.times().updated_at : now)) { fail(ErrorKind::invalid_record); }
    if (proof && (!captured.rows[0][0] || !detail::verify_password(*proof, *captured.rows[0][0]))) {
        fail(ErrorKind::forbidden);
    }

    const auto name = lock_name(connection_);
    if (connection_.scalar("SELECT IS_USED_LOCK(?)=CONNECTION_ID()", {name}) == "1") { fail(ErrorKind::stale); }
    Unlock unlock{connection_,name};
    if (connection_.scalar("SELECT GET_LOCK(?,0)", {name}) != "1") { fail(ErrorKind::stale); }
    auto transaction = connection_.transaction();
    for (const auto& [id, expected] : locked) {
        (void)id;
        if (accounts.locked_in_transaction(expected.account.id()) != expected) { fail(ErrorKind::stale); }
    }
    for (const auto& [cid, owner] : identity_bindings) {
        if (cid_owner(cid, true) != owner) { fail(ErrorKind::stale); }
    }
    auto current = connection_.query(credential_query + " FOR UPDATE", params(actor_id), {1,2,192,256});
    Erase erase_current{current};
    if (current.rows != captured.rows) { fail(ErrorKind::stale); }
    if (reviewer && connection_.query("SELECT created_at FROM dc24h_account_credentials WHERE account_id=? FOR UPDATE",
            {reviewer->account.id().value()}, {1,1,32,64}).rows.empty()) { fail(ErrorKind::forbidden); }
    auto replay = request_results(actor_id, key);
    if (!replay.empty()) {
        transaction.commit();
        return replay;
    }
    const auto duty = Repository(connection_).duty(actor_id, true);
    for (const auto& candidate : candidates) {
        if (duty && !duty->allows(session == Session::adc ? "adc" : "webadmin",candidate.kind,candidate.expires_at,now)) {
            fail(ErrorKind::forbidden);
        }
    }
    if (!reviewer && !candidates.empty()) {
        const auto settings = connection_.query("SELECT require_approval FROM dc24h_moderation_settings WHERE id=1 FOR UPDATE",
            {}, {1,1,4,16});
        const bool approval = !settings.rows.empty() && settings.rows.front()[0] == "1";
        for (const auto& candidate : candidates) {
            const bool reduced = previous && candidate.kind == previous->kind && candidate.subject == previous->subject &&
                candidate.expires_at && (!previous->expires_at || *candidate.expires_at <= *previous->expires_at);
            if (approval && !reduced && high_impact(candidate.kind, candidate.subject, candidate.expires_at, now)) {
                fail(ErrorKind::approval_required);
            }
        }
    }

    if (previous) {
        const auto rows = connection_.query("SELECT " + std::string(columns) + " FROM dc24h_bans WHERE id=? FOR UPDATE",
            params(previous->id), {1,10,256,2048});
        if (rows.rows.size() != 1 || decode(rows.rows.front()) != *previous) { fail(ErrorKind::stale); }
    }
    if (!candidates.empty()) {
        auto active = number(connection_.scalar(
            "SELECT COUNT(*) FROM dc24h_bans WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?)",
            {std::to_string(now)}), true);
        if (previous && (!previous->expires_at || *previous->expires_at > now)) { --active; }
        if (active + candidates.size() > max_active_bans) { fail(ErrorKind::capacity); }
    }

    if (previous) {
        const auto changed = connection_.execute_prepared(
            "UPDATE dc24h_bans SET revoked_at=?,revoked_by=?,revision=revision+1 WHERE id=? AND revision=?",
            params(now, actor_id, previous->id, previous->revision));
        if (changed.affected_rows != 1) { fail(ErrorKind::stale); }
        previous->revoked_at = now;
        previous->revoked_by = actor_id;
        ++previous->revision;
        audit.append_in_transaction("bans.revoke", actor_id, "ban", previous->id, now);
        if (candidates.empty()) { queue_notice(connection_,*previous,now); }
    }
    for (auto& candidate : candidates) {
        const auto written = connection_.execute_prepared(
            "INSERT INTO dc24h_bans(kind,subject,reason,created_at,expires_at,created_by) VALUES (?,?,?,?,?,?)",
            params(std::string(kind_key(candidate.kind)), candidate.subject, candidate.reason, now,
                   candidate.expires_at ? database::Parameter{*candidate.expires_at} : database::Parameter{nullptr}, actor_id));
        if (written.affected_rows != 1 || !written.insert_id) { fail(ErrorKind::invalid_record); }
        candidate.id = written.insert_id;
        audit.append_in_transaction("bans.create", actor_id, "ban", candidate.id, now);
        queue_notice(connection_,candidate,now);
    }
    if (previous) {
        if (candidates.empty()) { candidates.push_back(std::move(*previous)); }
        else {
            const auto linked = connection_.execute_prepared("INSERT INTO dc24h_ban_replacements(old_id,new_id) VALUES (?,?)",
                params(previous->id, candidates.front().id));
            if (linked.affected_rows != 1) { fail(ErrorKind::invalid_record); }
        }
    }
    if (!key.operation_id.empty()) {
        for (std::size_t index = 0; index < candidates.size(); ++index) {
            if (connection_.execute_prepared(
                    "INSERT INTO dc24h_ban_requests(actor_id,operation_id,position,intent,ban_id) VALUES (?,?,?,?,?)",
                    params(actor_id, std::string(key.operation_id), std::uint64_t(index), std::string(key.intent), candidates[index].id))
                    .affected_rows != 1) { fail(ErrorKind::invalid_record); }
        }
    }
    transaction.commit();
    return candidates;
}
} // namespace dc24h::bans
