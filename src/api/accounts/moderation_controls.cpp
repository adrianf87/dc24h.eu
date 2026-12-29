#include "internal.hpp"
#include "dc24h/text/public_text.hpp"

#include <nlohmann/json.hpp>

namespace dc24h::api::accounts_detail {
namespace {
using Json = nlohmann::json;

std::string reply(Json value) { return response(200, value.dump()); }
Json id(const database::Cell& cell) { return cell ? Json(*cell) : Json(nullptr); }
std::int64_t timestamp(std::string_view input) {
    const auto value = number(input, true);
    if (value > std::uint64_t(accounts::max_timestamp)) { bad(); }
    return static_cast<std::int64_t>(value);
}
Json time(const database::Cell& cell) { return cell ? Json(timestamp(*cell)) : Json(nullptr); }
void check_text(std::string_view value, std::size_t limit, bool empty = false) {
    if ((!empty && value.empty()) || value.size() > limit || !text::valid_public_text(value)) { bad(); }
}
class PolicyWriteLock {
public:
    explicit PolicyWriteLock(database::Connection& connection) : connection_(connection) {
        const auto key = connection_.scalar("SELECT CONCAT('dc24h:controls:',LEFT(SHA2(DATABASE(),256),40))");
        if (!key || connection_.scalar("SELECT GET_LOCK(?,0)", {*key}) != "1") { throw HttpError{409,"stale"}; }
        name_ = *key;
    }
    ~PolicyWriteLock() { try { (void)connection_.scalar("SELECT RELEASE_LOCK(?)", {name_}); } catch (...) {} }
    PolicyWriteLock(const PolicyWriteLock&) = delete;
    PolicyWriteLock& operator=(const PolicyWriteLock&) = delete;
private:
    database::Connection& connection_;
    std::string name_;
};
void account_hierarchy(database::Connection& connection, Stage4Actor actor, std::uint64_t target) {
    const auto first = accounts::AccountId::from_value(std::min(actor.account.id, target));
    const auto last = accounts::AccountId::from_value(std::max(actor.account.id, target));
    if (!first || !last || *first == *last) { throw HttpError{403,"forbidden"}; }
    accounts::AccountRepository repository(connection);
    const auto low = repository.locked_in_transaction(*first);
    const auto high = repository.locked_in_transaction(*last);
    if (!low || !high) { throw HttpError{404,"not_found"}; }
    const bool is_first = first->value() == actor.account.id;
    const auto& source = is_first ? low : high;
    const auto& destination = is_first ? high : low;
    if (source->revision != actor.account.revision || source->account.status() != accounts::Status::active ||
        !security::outranks(source->account.role(), destination->account.role())) { throw HttpError{403,"forbidden"}; }
}
std::string restrictions(const Fields& fields, database::Connection& connection, Stage4Actor actor, bool& written) {
    const auto operation = fields.get("operation");
    if (operation == "restrictions.list") {
        fields.exact({"operation","session_digest","before"});
        const auto cursor = number(fields.get("before"),true);
        const auto query = std::string("SELECT id,account_id,ban_id,scope,reason,starts_at,ends_at,shortened_until,revoked_at,revision "
            "FROM dc24h_account_restrictions ") + (cursor ? "WHERE id<? " : "") + "ORDER BY id DESC LIMIT 17";
        const auto rows = connection.query(query, cursor ? database::Parameters{cursor} : database::Parameters{}, {17,10,256,16384});
        auto rules = Json::array();
        for (const auto& row : rows.rows) {
            if (rules.size() == 16) { break; }
            rules.push_back({{"id",id(row[0])},{"account",id(row[1])},{"ban_id",id(row[2])},{"scope",id(row[3])},
                {"reason",id(row[4])},{"starts_at",time(row[5])},{"ends_at",time(row[6])},{"shortened_until",time(row[7])},
                {"revoked_at",time(row[8])},{"revision",id(row[9])}});
        }
        const auto next = rows.rows.size() > rules.size() ? Json(rules.back()["id"]) : Json(nullptr);
        return reply({{"rules",std::move(rules)},{"next_before",next},{"observed_at",bans::Directory::now()}});
    }
    if (!security::allows(actor.role, security::Permission::mute_users)) { throw HttpError{403,"forbidden"}; }
    const auto now = bans::Directory::now();
    if (operation == "restrictions.create") {
        fields.exact({"operation","session_digest","account","scope","reason","seconds","ban_id"});
        const auto target = number(fields.get("account"));
        const auto ban = number(fields.get("ban_id"),true);
        const auto scope = fields.get("scope");
        const auto reason = fields.get("reason");
        check_text(reason,256);
        if (!bans::parse_feature(scope) || (ban && scope == "search")) { bad(); }
        PolicyWriteLock serialized(connection);
        auto transaction = connection.transaction();
        account_hierarchy(connection,actor,target);
        auto start = now;
        if (ban) {
            const auto match = connection.query(
                "SELECT expires_at FROM dc24h_bans WHERE id=? AND kind='account' AND subject=? AND revoked_at IS NULL FOR UPDATE",
                {ban,std::to_string(target)}, {1,1,32,64});
            const auto time = match.rows.empty() ? std::nullopt : match.rows.front()[0];
            if (!time || timestamp(*time) <= now) { bad(); }
            start = timestamp(*time);
        }
        const auto end = bans::expires_after(start,number(fields.get("seconds")));
        // The account row serializes quota checks for concurrent restrictions on this account.
        const auto count = connection.scalar("SELECT COUNT(*) FROM dc24h_account_restrictions WHERE account_id=? "
            "AND revoked_at IS NULL AND COALESCE(shortened_until,ends_at)>?", {std::to_string(target),std::to_string(now)});
        if (!count || number(*count,true) >= 16) { throw HttpError{409,"ban_capacity"}; }
        const auto total = connection.scalar(
            "SELECT COUNT(*) FROM dc24h_account_restrictions WHERE revoked_at IS NULL AND COALESCE(shortened_until,ends_at)>?",
            {std::to_string(now)});
        if (!total || number(*total,true) >= bans::max_active_bans) { throw HttpError{409,"ban_capacity"}; }
        const auto result = connection.execute_prepared(
            "INSERT INTO dc24h_account_restrictions(account_id,actor_id,ban_id,scope,reason,starts_at,ends_at) VALUES (?,?,?,?,?,?,?)",
            {target,actor.account.id,ban ? database::Parameter{ban} : database::Parameter{nullptr},std::string(scope),std::string(reason),start,end});
        transaction.commit();
        written = true;
        return reply({{"id",std::to_string(result.insert_id)},{"starts_at",start},{"ends_at",end}});
    }
    if (operation == "restrictions.shorten") {
        fields.exact({"operation","session_digest","id","revision","end"});
        const auto id = number(fields.get("id"));
        const auto revision = number(fields.get("revision"));
        const auto end = timestamp(fields.get("end"));
        const auto target = connection.scalar("SELECT MAX(account_id) FROM dc24h_account_restrictions WHERE id=?", {std::to_string(id)});
        if (!target) { throw HttpError{404,"not_found"}; }
        auto transaction = connection.transaction();
        account_hierarchy(connection,actor,number(*target));
        const auto rows = connection.query(
            "SELECT starts_at,COALESCE(shortened_until,ends_at) FROM dc24h_account_restrictions "
            "WHERE id=? AND revision=? AND revoked_at IS NULL FOR UPDATE", {id,revision}, {1,2,32,128});
        if (rows.rows.empty()) { throw HttpError{409,"stale"}; }
        if (end != 0 && (end <= now || end <= timestamp(*rows.rows.front()[0]) || end >= timestamp(*rows.rows.front()[1]))) { bad(); }
        const auto changed = end == 0 ? connection.execute_prepared(
            "UPDATE dc24h_account_restrictions SET revoked_at=?,revision=revision+1 WHERE id=? AND revision=?", {now,id,revision}) :
            connection.execute_prepared("UPDATE dc24h_account_restrictions SET shortened_until=?,revision=revision+1 WHERE id=? AND revision=?",
                {end,id,revision});
        if (changed.affected_rows != 1) { throw HttpError{409,"stale"}; }
        transaction.commit();
        written = true;
        return reply({{"changed",true}});
    }
    throw HttpError{404,"not_found"};
}

std::string reviews(const Fields& fields, database::Connection& connection, Stage4Actor actor, bool& written) {
    const auto operation = fields.get("operation");
    if (operation == "bans.reviews") {
        fields.exact({"operation","session_digest","after"});
        const auto rows = connection.query("SELECT ban_id,assignee_id,written_by,due_at,note,reviewed_at "
            "FROM dc24h_ban_reviews WHERE ban_id>? ORDER BY ban_id LIMIT 17", {number(fields.get("after"),true)}, {17,6,512,16384});
        auto reviews = Json::array();
        for (const auto& row : rows.rows) {
            if (reviews.size() == 16) { break; }
            reviews.push_back({{"ban",id(row[0])},{"assignee",id(row[1])},{"writer",id(row[2])},
                {"due_at",time(row[3])},{"note",id(row[4])},{"reviewed_at",time(row[5])}});
        }
        const auto next = rows.rows.size() > reviews.size() ? Json(reviews.back()["ban"]) : Json(nullptr);
        return reply({{"reviews",std::move(reviews)},{"next_after",next}});
    }
    if (operation != "bans.review.set") { throw HttpError{404,"not_found"}; }
    fields.exact({"operation","session_digest","id","assignee","due_at","note","reviewed"});
    const auto ban = number(fields.get("id"));
    const auto assignee = number(fields.get("assignee"));
    const auto due = timestamp(fields.get("due_at"));
    const auto note = fields.get("note");
    const auto mark = fields.get("reviewed");
    const auto now = bans::Directory::now();
    check_text(note,512,true);
    if ((mark != "0" && mark != "1") || (mark == "0" && due < now)) { bad(); }
    const auto assignee_role = connection.scalar("SELECT MAX(role) FROM dc24h_accounts WHERE id=? AND status='active'", {std::to_string(assignee)});
    const auto role = assignee_role ? accounts::parse_role(*assignee_role) : std::nullopt;
    if (!role || !security::allows(*role,security::Permission::ban_users)) { bad(); }
    if (!bans::Repository(connection).find(ban)) { throw HttpError{404,"not_found"}; }
    (void)connection.execute_prepared(
        "INSERT INTO dc24h_ban_reviews(ban_id,assignee_id,written_by,due_at,note,reviewed_at) VALUES (?,?,?,?,?,?) "
        "ON DUPLICATE KEY UPDATE assignee_id=VALUES(assignee_id),written_by=VALUES(written_by),due_at=VALUES(due_at),"
        "note=VALUES(note),reviewed_at=VALUES(reviewed_at)",
        {ban,assignee,actor.account.id,due,std::string(note),mark == "1" ? database::Parameter{now} : database::Parameter{nullptr}});
    written = true;
    return reply({{"changed",true}});
}

std::string duties(const Fields& fields, database::Connection& connection, Stage4Actor actor, bool& written) {
    const auto operation = fields.get("operation");
    const auto now = bans::Directory::now();
    if (operation == "duties.list") {
        fields.exact({"operation","session_digest","after"});
        const auto rows = connection.query(
            "SELECT account_id,starts_at,ends_at,max_seconds,channels,scope,revoked_at,revision FROM dc24h_moderation_duties "
            "WHERE account_id>? AND (?=1 OR account_id=?) ORDER BY account_id LIMIT 17",
            {number(fields.get("after"),true),std::uint64_t(actor.role==accounts::Role::owner),actor.account.id},
            {17,8,64,8192});
        auto duties = Json::array();
        for (const auto& row : rows.rows) {
            if (duties.size() == 16) { break; }
            duties.push_back({{"account",id(row[0])},{"starts_at",time(row[1])},{"ends_at",time(row[2])},
                {"max_seconds",time(row[3])},{"channels",id(row[4])},{"scope",id(row[5])},{"revoked_at",time(row[6])},{"revision",id(row[7])}});
        }
        const auto next = rows.rows.size() > duties.size() ? Json(duties.back()["account"]) : Json(nullptr);
        return reply({{"duties",std::move(duties)},{"next_after",next},{"observed_at",now}});
    }
    if (actor.role != accounts::Role::owner) { throw HttpError{403,"forbidden"}; }
    if (operation == "duties.set") {
        fields.exact({"operation","session_digest","account","starts_at","ends_at","max_seconds","channels","scope","revision"});
        const auto account = number(fields.get("account"));
        const auto start = timestamp(fields.get("starts_at"));
        const auto end = timestamp(fields.get("ends_at"));
        const auto maximum = number(fields.get("max_seconds"));
        const auto revision = number(fields.get("revision"),true);
        const auto channels = fields.get("channels");
        const auto scope = fields.get("scope");
        if (start >= end || end <= now || maximum > bans::max_duration_seconds ||
            (scope != "kick" && scope != "account" && scope != "combined") ||
            (channels != "adc" && channels != "webadmin" && channels != "both")) { bad(); }
        auto transaction = connection.transaction();
        account_hierarchy(connection,actor,account);
        const auto staff = connection.scalar("SELECT MAX(role) FROM dc24h_accounts WHERE id=? AND status='active'", {std::to_string(account)});
        const auto role = staff ? accounts::parse_role(*staff) : std::nullopt;
        if (!role || !security::allows(*role,security::Permission::revoke_sessions)) { bad(); }
        if (revision) {
            const auto update = connection.execute_prepared(
                "UPDATE dc24h_moderation_duties SET starts_at=?,ends_at=?,max_seconds=?,channels=?,scope=?,revoked_at=NULL,revision=revision+1 "
                "WHERE account_id=? AND revision=?",
                {start,end,maximum,std::string(channels),std::string(scope),account,revision});
            if (update.affected_rows != 1) { throw HttpError{409,"stale"}; }
        } else {
            if (bans::Repository(connection).duty(account,true)) { throw HttpError{409,"stale"}; }
            (void)connection.execute_prepared(
                "INSERT INTO dc24h_moderation_duties(account_id,starts_at,ends_at,max_seconds,channels,scope) VALUES (?,?,?,?,?,?)",
                {account,start,end,maximum,std::string(channels),std::string(scope)});
        }
        transaction.commit();
    } else if (operation == "duties.revoke") {
        fields.exact({"operation","session_digest","account","revision"});
        const auto account = number(fields.get("account"));
        auto transaction = connection.transaction();
        account_hierarchy(connection,actor,account);
        if (connection.execute_prepared("UPDATE dc24h_moderation_duties SET revoked_at=?,revision=revision+1 WHERE account_id=? "
            "AND revision=? AND revoked_at IS NULL", {now,account,number(fields.get("revision"))}).affected_rows != 1) {
            throw HttpError{409,"stale"};
        }
        transaction.commit();
    } else { throw HttpError{404,"not_found"}; }
    written = true;
    return reply({{"changed",true}});
}

std::string exceptions(const Fields& fields, database::Connection& connection, Stage4Actor actor, bool& written) {
    const auto operation = fields.get("operation");
    if (actor.role != accounts::Role::owner) { throw HttpError{403,"forbidden"}; }
    const auto now = bans::Directory::now();
    if (operation == "exceptions.list") {
        fields.exact({"operation","session_digest","before"});
        const auto before = number(fields.get("before"),true);
        const auto rows = connection.query(std::string("SELECT id,ban_id,account_id,reason,ends_at,revoked_at,revision "
            "FROM dc24h_ban_ip_exceptions ") + (before ? "WHERE id<? " : "") + "ORDER BY id DESC LIMIT 17",
            before ? database::Parameters{before} : database::Parameters{}, {17,7,256,16384});
        auto exceptions = Json::array();
        for (const auto& row : rows.rows) {
            if (exceptions.size() == 16) { break; }
            exceptions.push_back({{"id",id(row[0])},{"ban_id",id(row[1])},{"account",id(row[2])},
                {"reason",id(row[3])},{"ends_at",time(row[4])},{"revoked_at",time(row[5])},{"revision",id(row[6])}});
        }
        const auto next = rows.rows.size() > exceptions.size() ? Json(exceptions.back()["id"]) : Json(nullptr);
        return reply({{"exceptions",std::move(exceptions)},{"next_before",next}});
    }
    if (operation == "exceptions.create") {
        fields.exact({"operation","session_digest","ban_id","account","reason","seconds"});
        const auto ban = number(fields.get("ban_id"));
        const auto account = number(fields.get("account"));
        const auto seconds = number(fields.get("seconds"));
        const auto reason = fields.get("reason");
        check_text(reason,256);
        if (seconds > 86400) { bad(); }
        PolicyWriteLock lock(connection);
        auto transaction = connection.transaction();
        account_hierarchy(connection,actor,account);
        const auto current = connection.query("SELECT id,expires_at FROM dc24h_bans "
            "WHERE id=? AND kind='ip' AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?) FOR UPDATE",
            {ban,now}, {1,2,32,128});
        if (current.rows.empty()) { throw HttpError{404,"not_found"}; }
        const auto capacity = connection.scalar("SELECT COUNT(*) FROM dc24h_ban_ip_exceptions "
            "WHERE revoked_at IS NULL AND ends_at>?", {std::to_string(now)});
        if (!capacity || number(*capacity,true) >= 64) { throw HttpError{409,"ban_capacity"}; }
        const auto end = std::min(bans::expires_after(now,seconds),
            current.rows.front()[1] ? timestamp(*current.rows.front()[1]) : accounts::max_timestamp);
        (void)connection.execute_prepared(
            "INSERT INTO dc24h_ban_ip_exceptions(ban_id,account_id,created_by,reason,ends_at) VALUES (?,?,?,?,?)",
            {ban,account,actor.account.id,std::string(reason),end});
        transaction.commit();
    } else if (operation == "exceptions.revoke") {
        fields.exact({"operation","session_digest","id","revision"});
        if (connection.execute_prepared("UPDATE dc24h_ban_ip_exceptions SET revoked_at=?,revision=revision+1 "
            "WHERE id=? AND revision=? AND revoked_at IS NULL",
            {now,number(fields.get("id")),number(fields.get("revision"))}).affected_rows != 1) {
            throw HttpError{409,"stale"};
        }
    } else { throw HttpError{404,"not_found"}; }
    written = true;
    return reply({{"changed",true}});
}

std::string redirects(const Fields& fields, database::Connection& connection, Stage4Actor actor, bool& written) {
    const auto operation = fields.get("operation");
    if (actor.role != accounts::Role::owner) { throw HttpError{403,"forbidden"}; }
    if (operation == "redirects.list") {
        fields.exact({"operation","session_digest"});
        const auto rows = connection.query("SELECT id,label,address,enabled,revision FROM dc24h_moderation_redirects ORDER BY id",
            {}, {16,5,256,8192});
        auto locations = Json::array();
        for (const auto& row : rows.rows) {
            locations.push_back({{"id",id(row[0])},{"label",id(row[1])},{"address",id(row[2])},{"enabled",row[3]=="1"},{"revision",id(row[4])}});
        }
        return reply({{"redirects",std::move(locations)}});
    }
    if (operation != "redirects.set") { throw HttpError{404,"not_found"}; }
    fields.exact({"operation","session_digest","id","revision","label","address","enabled"});
    const auto key = number(fields.get("id"),true);
    const auto revision = number(fields.get("revision"),true);
    const auto label = fields.get("label");
    const auto address = fields.get("address");
    const auto enabled = fields.get("enabled");
    check_text(label,64);
    const auto url = hublist::parse_url(address,true);
    if (!url || !url->native() || address.size() > 256 || (enabled != "1" && enabled != "0") || bool(key) != bool(revision)) { bad(); }
    PolicyWriteLock lock(connection);
    if (key) {
        if (connection.execute_prepared(
                "UPDATE dc24h_moderation_redirects SET label=?,address=?,enabled=?,revision=revision+1 WHERE id=? AND revision=?",
                {std::string(label),std::string(address),number(enabled,true),key,revision}).affected_rows != 1) {
            throw HttpError{409,"stale"};
        }
    } else {
        const auto capacity = connection.scalar("SELECT COUNT(*) FROM dc24h_moderation_redirects");
        if (!capacity || number(*capacity,true) >= 16) { throw HttpError{409,"ban_capacity"}; }
        (void)connection.execute_prepared("INSERT INTO dc24h_moderation_redirects(label,address,enabled) VALUES (?,?,?)",
            {std::string(label),std::string(address),number(enabled,true)});
    }
    written = true;
    return reply({{"changed",true}});
}
} // namespace

std::string moderation_controls(const Fields& fields, database::Connection& connection, Stage4Actor actor, bool& written) {
    if (!security::allows(actor.role, security::Permission::ban_users) ||
        !security::allows(actor.role, security::Permission::manage_blocks)) { throw HttpError{403,"forbidden"}; }
    const auto operation = fields.get("operation");
    if (operation.starts_with("restrictions.")) { return restrictions(fields,connection,actor,written); }
    if (operation.starts_with("duties.")) { return duties(fields,connection,actor,written); }
    if (operation.starts_with("exceptions.")) { return exceptions(fields,connection,actor,written); }
    if (operation.starts_with("redirects.")) { return redirects(fields,connection,actor,written); }
    return reviews(fields,connection,actor,written);
}

} // namespace dc24h::api::accounts_detail
