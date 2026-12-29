#include "internal.hpp"
#include "dc24h/text/public_text.hpp"

#include <nlohmann/json.hpp>

namespace dc24h::api::accounts_detail {
namespace {
using Json = nlohmann::json;

std::string reply(Json value) { return response(200, value.dump()); }
std::string_view value(const database::Cell& cell) {
    if (!cell) { throw HttpError{503,"unavailable"}; }
    return *cell;
}
Json id(const database::Cell& cell) { return cell ? Json(*cell) : Json(nullptr); }
Json time(const database::Cell& cell) { return cell ? Json(number(*cell,true)) : Json(nullptr); }
void text_value(std::string_view input, std::size_t maximum, bool empty = false) {
    if ((!empty && input.empty()) || input.size() > maximum || !text::valid_public_text(input)) { bad(); }
}
void require(Stage4Actor actor, security::Permission permission) {
    if (!security::allows(actor.role, permission)) { throw HttpError{403,"forbidden"}; }
}
void event(database::Connection& connection, std::uint64_t case_id, std::optional<std::uint64_t> actor,
    std::string_view type, std::optional<std::uint64_t> record, std::string_view message, std::int64_t now) {
    (void)connection.execute_prepared(
        "INSERT INTO dc24h_moderation_case_events(case_id,actor_id,event_type,record_id,message,occurred_at) VALUES (?,?,?,?,?,?)",
        {case_id,actor ? database::Parameter{*actor} : database::Parameter{nullptr},std::string(type),
         record ? database::Parameter{*record} : database::Parameter{nullptr},std::string(message),now});
}
constexpr auto case_fields = "id,reference,subject_kind,subject,title,assigned_to,created_by,created_at,state,revision";
Json case_row(const database::Row& row) {
    return {{"id",id(row[0])},{"reference",value(row[1])},{"kind",value(row[2])},{"subject",value(row[3])},{"title",value(row[4])},
        {"assignee",id(row[5])},{"created_by",id(row[6])},{"created_at",time(row[7])},{"state",value(row[8])},{"revision",id(row[9])}};
}
std::string own_decisions(const Fields& fields, database::Connection& connection, Stage4Actor actor) {
    fields.exact({"operation","session_digest","before"});
    const auto before = number(fields.get("before"),true);
    const auto rows = connection.query(
        "SELECT b.id,b.reason,b.created_at,b.expires_at,b.revoked_at,"
        "(SELECT c.reference FROM dc24h_moderation_cases c JOIN dc24h_moderation_case_events e ON e.case_id=c.id "
        "WHERE c.subject_kind='account' AND c.subject=b.subject AND e.event_type='ban' AND e.record_id=b.id ORDER BY e.id DESC LIMIT 1),"
        "(SELECT old_id FROM dc24h_ban_replacements r WHERE r.new_id=b.id),"
        "(SELECT m.state FROM dc24h_moderation_mail m WHERE m.ban_id=b.id ORDER BY m.id DESC LIMIT 1) "
        "FROM dc24h_bans b WHERE b.kind='account' AND b.subject=? " +
        std::string(before ? "AND b.id<? " : "") + "ORDER BY b.id DESC LIMIT 17",
        before ? database::Parameters{std::to_string(actor.account.id),before} :
            database::Parameters{std::to_string(actor.account.id)}, {17,8,256,16384});
    auto messages = Json::array();
    const auto now = bans::Directory::now();
    for (const auto& row : rows.rows) {
        if (messages.size() == 16) { break; }
        const auto state = row[4] ? "revoked" : !row[3] ? "permanent" :
            number(*row[3]) <= static_cast<std::uint64_t>(now) ? "expired" : "temporary";
        messages.push_back({{"id",id(row[0])},{"reason",value(row[1])},{"created_at",time(row[2])},
            {"expires_at",time(row[3])},{"revoked_at",time(row[4])},{"state",state},{"case_reference",id(row[5])},
            {"replaces",id(row[6])},{"mail_state",id(row[7])}});
    }
    const auto next = rows.rows.size() > messages.size() ? Json(messages.back()["id"]) : Json(nullptr);
    const bool mail = connection.scalar(
        "SELECT MAX(enabled) FROM dc24h_moderation_mail_preferences WHERE account_id=?", {std::to_string(actor.account.id)}) == "1";
    return reply({{"messages",std::move(messages)},{"next_before",next},{"observed_at",now},{"mail_enabled",mail}});
}
std::string appeal(const Fields& fields, database::Connection& connection, Stage4Actor actor) {
    fields.exact({"operation","session_digest","id","message"});
    const auto decision = number(fields.get("id"));
    const auto message = fields.get("message");
    text_value(message,512);
    const auto subject = std::to_string(actor.account.id);
    auto transaction = connection.transaction();
    const auto found = connection.query("SELECT id FROM dc24h_bans WHERE id=? AND kind='account' AND subject=? FOR UPDATE",
        {decision,subject}, {1,1,32,64});
    if (found.rows.empty()) { throw HttpError{404,"not_found"}; }
    const auto existing = connection.scalar(
        "SELECT MAX(c.id) FROM dc24h_moderation_cases c JOIN dc24h_moderation_case_events e ON e.case_id=c.id "
        "WHERE c.subject_kind='account' AND c.subject=? AND e.event_type='ban' AND e.record_id=? AND c.state='open'",
        {subject,std::to_string(decision)});
    const auto now = bans::Directory::now();
    std::uint64_t case_id{};
    if (existing) { case_id = number(*existing); }
    else {
        const auto created = connection.execute_prepared(
            "INSERT INTO dc24h_moderation_cases(reference,subject_kind,subject,title,assigned_to,created_by,created_at) "
            "VALUES (?,'account',?,'Ban appeal',0,?,?)",
            {admin::make_moderation_instance(),subject,actor.account.id,now});
        case_id = created.insert_id;
        event(connection,case_id,actor.account.id,"ban",decision,{},now);
    }
    event(connection,case_id,actor.account.id,"appeal",decision,message,now);
    transaction.commit();
    return reply({{"received",true}});
}

std::string list_cases(const Fields& fields, database::Connection& connection) {
    fields.exact({"operation","session_digest","before","state"});
    const auto state = fields.get("state");
    if (state != "open" && state != "closed" && state != "archived") { bad(); }
    const auto before = number(fields.get("before"),true);
    const auto rows = connection.query(std::string("SELECT ") + case_fields +
        " FROM dc24h_moderation_cases WHERE state=?" + (before ? " AND id<?" : "") + " ORDER BY id DESC LIMIT 17",
        before ? database::Parameters{std::string(state),before} : database::Parameters{std::string(state)}, {17,10,256,16384});
    auto cases = Json::array();
    for (const auto& row : rows.rows) {
        if (cases.size() == 16) { break; }
        cases.push_back(case_row(row));
    }
    const auto next = rows.rows.size() > cases.size() ? Json(cases.back()["id"]) : Json(nullptr);
    return reply({{"cases",std::move(cases)},{"next_before",next}});
}
std::string case_detail(const Fields& fields, database::Connection& connection, Stage4Actor actor) {
    fields.exact({"operation","session_digest","id","after"});
    const auto case_id = number(fields.get("id"));
    const auto after = number(fields.get("after"), true);
    const auto case_rows = connection.query(std::string("SELECT ") + case_fields +
        " FROM dc24h_moderation_cases WHERE id=?", {case_id}, {1,10,256,2048});
    if (case_rows.rows.empty()) { throw HttpError{404,"not_found"}; }
    const auto rows = connection.query(
        "SELECT id,actor_id,event_type,record_id,message,occurred_at FROM dc24h_moderation_case_events "
        "WHERE case_id=? AND id>? ORDER BY id LIMIT 17", {case_id,after}, {17,6,512,16384});
    const bool staff_note = security::allows(actor.role, security::Permission::manage_configuration);
    auto events = Json::array();
    for (const auto& row : rows.rows) {
        if (events.size() == 16) { break; }
        const auto type = value(row[2]);
        events.push_back({{"id",id(row[0])},{"actor",id(row[1])},{"type",type},{"record_id",id(row[3])},
            {"message",type == "note" && !staff_note ? std::string_view{} : value(row[4])},{"at",time(row[5])}});
    }
    const auto after_event = rows.rows.size() > events.size() ? Json(events.back()["id"]) : Json(nullptr);
    const auto incidents = connection.query(
        "SELECT d.category,COUNT(DISTINCT k.id) FROM dc24h_moderation_case_events e "
        "JOIN dc24h_live_kick_audit k ON e.record_id=k.id JOIN dc24h_live_kick_details d ON d.kick_id=k.id "
        "WHERE e.case_id=? AND e.event_type='kick' AND k.outcome='succeeded' AND d.category<>'technical' AND k.occurred_at>=? "
        "GROUP BY d.category ORDER BY d.category LIMIT 8",
        {case_id,bans::Directory::now()-7*86400}, {8,2,32,512});
    auto counts = Json::array();
    std::uint64_t total{}, largest{};
    for (const auto& incident : incidents.rows) {
        const auto count = number(value(incident[1]),true);
        counts.push_back({{"category",value(incident[0])},{"count",count}});
        total += count;
        largest = std::max(largest,count);
    }
    return reply({{"case",case_row(case_rows.rows.front())},{"events",std::move(events)},{"next_after",after_event},
        {"confirmed_kicks_7d",total},{"by_category",std::move(counts)},{"largest_category",largest}});
}
std::string retention(const Fields& fields, database::Connection& connection, Stage4Actor actor, bool& written) {
    fields.exact({"operation","session_digest","before"});
    if (actor.role != accounts::Role::owner) { throw HttpError{403,"forbidden"}; }
    const auto before = number(fields.get("before"));
    const auto now = static_cast<std::uint64_t>(bans::Directory::now());
    if (before >= now) { bad(); }
    constexpr std::string_view predicate = " c.state='archived' AND e.event_type IN ('note','appeal') AND "
        "e.message<>'' AND e.occurred_at<?";
    if (fields.get("operation") == "cases.retention.preview") {
        const auto rows = connection.query("SELECT COUNT(DISTINCT c.id),COUNT(*),MIN(e.occurred_at),MAX(e.occurred_at) "
            "FROM dc24h_moderation_case_events e JOIN dc24h_moderation_cases c ON c.id=e.case_id WHERE" + std::string(predicate),
            {before},{1,4,32,256});
        if (rows.rows.size() != 1) { throw HttpError{503,"unavailable"}; }
        const auto& row = rows.rows.front();
        return reply({{"cases",time(row[0])},{"entries",time(row[1])},{"first",time(row[2])},{"last",time(row[3])}});
    }
    const auto result = connection.execute_prepared(
        "UPDATE dc24h_moderation_case_events e JOIN dc24h_moderation_cases c ON c.id=e.case_id SET e.message='' WHERE" +
        std::string(predicate),{before});
    written = true;
    return reply({{"redacted",result.affected_rows}});
}

std::string moderation_metrics(database::Connection& connection, Stage4Actor actor) {
    if (actor.role != accounts::Role::owner) { throw HttpError{403,"forbidden"}; }
    const auto kick = connection.query("SELECT outcome,COUNT(*) FROM dc24h_live_kick_audit GROUP BY outcome",{}, {3,2,32,256});
    auto result = Json{{"started",0},{"succeeded",0},{"failed",0}};
    for (const auto& row : kick.rows) {
        const auto outcome = value(row[0]);
        if (result.contains(outcome)) { result[std::string(outcome)] = time(row[1]); }
    }
    const auto count = [&](std::string_view query) { return time(connection.scalar(std::string(query))); };
    result["waiting_plans"] = count("SELECT COUNT(*) FROM dc24h_ban_plans WHERE state='pending'");
    result["corrections"] = count("SELECT COUNT(*) FROM dc24h_ban_replacements");
    result["appeals"] = count("SELECT COUNT(*) FROM dc24h_moderation_case_events WHERE event_type='appeal'");
    result["open_appeals"] = count("SELECT COUNT(DISTINCT c.id) FROM dc24h_moderation_cases c "
        "JOIN dc24h_moderation_case_events e ON e.case_id=c.id AND e.event_type='appeal' WHERE c.state='open'");
    return reply(std::move(result));
}
std::string create_case(const Fields& fields, database::Connection& connection, Stage4Actor actor) {
    fields.exact({"operation","session_digest","kind","subject","title"});
    const auto kind = bans::parse_kind(fields.get("kind"));
    const auto subject = kind ? bans::canonical_subject(*kind, fields.get("subject")) : std::nullopt;
    const auto title = fields.get("title");
    text_value(title,256);
    if (!subject) { bad(); }
    const auto now = bans::Directory::now();
    const auto reference = admin::make_moderation_instance();
    auto transaction = connection.transaction();
    const auto written = connection.execute_prepared(
        "INSERT INTO dc24h_moderation_cases(reference,subject_kind,subject,title,assigned_to,created_by,created_at) VALUES (?,?,?,?,?,?,?)",
        {reference,std::string(bans::kind_key(*kind)),*subject,std::string(title),actor.account.id,actor.account.id,now});
    event(connection,written.insert_id,actor.account.id,"opened",{}, {},now);
    transaction.commit();
    return reply({{"id",std::to_string(written.insert_id)},{"reference",reference}});
}
std::string change_case(const Fields& fields, database::Connection& connection, Stage4Actor actor) {
    fields.exact({"operation","session_digest","id","revision","change","value"});
    const auto id = number(fields.get("id"));
    const auto revision = number(fields.get("revision"));
    const auto change = fields.get("change");
    const auto input = fields.get("value");
    const auto now = bans::Directory::now();
    std::optional<bans::Record> ban;
    if (change == "ban") {
        ban = bans::Repository(connection).find(number(input));
        if (!ban) { throw HttpError{404,"not_found"}; }
    }
    auto transaction = connection.transaction();
    const auto rows = connection.query(
        "SELECT state,revision,subject_kind,subject FROM dc24h_moderation_cases WHERE id=? FOR UPDATE",
        {id}, {1,4,64,256});
    if (rows.rows.empty()) { throw HttpError{404,"not_found"}; }
    const auto& row = rows.rows.front();
    if (number(value(row[1])) != revision) { throw HttpError{409,"stale"}; }
    auto state = value(row[0]);
    std::optional<std::uint64_t> assignee, record;
    auto message = std::string_view{};
    if (change == "archive") {
        if (actor.role != accounts::Role::owner || state != "closed") { throw HttpError{403,"forbidden"}; }
        state = "archived";
    } else {
        if (state == "archived") { throw HttpError{409,"stale"}; }
        if (change == "close" || change == "reopen") { state = change == "close" ? "closed" : "open"; }
        else if (change == "assign") {
            assignee = number(input);
            const auto candidate = connection.scalar("SELECT MAX(role) FROM dc24h_accounts WHERE id=? AND status='active'",
                {std::to_string(*assignee)});
            const auto role = candidate ? accounts::parse_role(*candidate) : std::nullopt;
            if (!role || !security::allows(*role,security::Permission::read_audit)) { bad(); }
            record = assignee;
        } else if (change == "note") {
            require(actor,security::Permission::manage_configuration);
            text_value(input,512);
            message = input;
        } else if (change == "ban") {
            if (value(row[2]) != bans::kind_key(ban->kind) || value(row[3]) != ban->subject) { bad(); }
            record = ban->id;
        } else if (change == "kick") {
            record = number(input);
            const auto kick = audit::Repository(connection).kick(*record);
            if (!kick) { throw HttpError{404,"not_found"}; }
            if (kick->details.target_kind != value(row[2]) || kick->details.target_subject != value(row[3])) { bad(); }
        } else { bad(); }
    }
    const auto written = connection.execute_prepared(
        "UPDATE dc24h_moderation_cases SET state=?,assigned_to=COALESCE(?,assigned_to),revision=revision+1 WHERE id=? AND revision=?",
        {std::string(state),assignee ? database::Parameter{*assignee} : database::Parameter{nullptr},id,revision});
    if (written.affected_rows != 1) { throw HttpError{409,"stale"}; }
    event(connection,id,actor.account.id,change,record,message,now);
    transaction.commit();
    return reply({{"revision",std::to_string(revision+1)},{"state",state}});
}
} // namespace

std::string moderation_cases(const Fields& fields, database::Connection& connection, Stage4Actor actor, bool& written) {
    const auto operation = fields.get("operation");
    if (operation == "my.moderation") { return own_decisions(fields,connection,actor); }
    if (operation == "my.moderation.mail") {
        fields.exact({"operation","session_digest","enabled"});
        const auto enabled = fields.get("enabled");
        if (enabled != "1" && enabled != "0") { bad(); }
        auto transaction = connection.transaction();
        if (enabled == "1" && connection.query(
                "SELECT account_id FROM dc24h_emails WHERE account_id=? AND verified_at IS NOT NULL FOR UPDATE",
                {actor.account.id}, {1,1,32,64}).rows.empty()) { throw HttpError{403,"forbidden"}; }
        (void)connection.execute_prepared(
            "INSERT INTO dc24h_moderation_mail_preferences(account_id,enabled) VALUES (?,?) "
            "ON DUPLICATE KEY UPDATE enabled=VALUES(enabled)", {actor.account.id,number(enabled,true)});
        if (enabled == "0") {
            (void)connection.execute_prepared("UPDATE dc24h_moderation_mail SET state='skipped' "
                "WHERE account_id=? AND state='pending'", {actor.account.id});
        }
        transaction.commit();
        written = true;
        return reply({{"mail_enabled",enabled=="1"}});
    }
    if (operation == "my.appeal") {
        auto body = appeal(fields,connection,actor);
        written = true;
        return body;
    }
    require(actor,security::Permission::read_audit);
    if (operation == "cases.metrics") {
        fields.exact({"operation","session_digest"});
        return moderation_metrics(connection,actor);
    }
    if (operation == "cases.retention.preview" || operation == "cases.retention.apply") {
        return retention(fields,connection,actor,written);
    }
    if (operation == "cases.list") { return list_cases(fields,connection); }
    if (operation == "cases.detail") { return case_detail(fields,connection,actor); }
    require(actor,security::Permission::revoke_sessions);
    if (operation != "cases.create" && operation != "cases.change") { throw HttpError{404,"not_found"}; }
    auto result = operation == "cases.create" ? create_case(fields,connection,actor) : change_case(fields,connection,actor);
    written = true;
    return result;
}
std::string public_appeal(const Fields& fields, database::Connection& connection, bool& written) {
    fields.exact({"operation","session_digest","reference","message","contact"});
    const auto reference = fields.get("reference");
    const auto message = fields.get("message");
    const auto contact = fields.get("contact");
    if (!fields.get("session_digest").empty() || reference.size() != 32 ||
        reference.find_first_not_of("0123456789abcdef") != reference.npos) { bad(); }
    text_value(message,384);
    text_value(contact,96,true);
    auto transaction = connection.transaction();
    const auto rows = connection.query("SELECT id FROM dc24h_moderation_cases WHERE reference=? AND state<>'archived' FOR UPDATE",
        {std::string(reference)}, {1,1,32,64});
    if (!rows.rows.empty()) {
        const auto case_id = number(value(rows.rows.front()[0]));
        event(connection,case_id,{},"appeal",{},contact.empty() ? std::string(message) :
            std::string(message) + " | " + std::string(contact),bans::Directory::now());
        (void)connection.execute_prepared(
            "UPDATE dc24h_moderation_cases SET state='open',revision=revision+1 WHERE id=?", {case_id});
    }
    transaction.commit();
    written = true;
    return reply({{"received",true}});
}
} // namespace dc24h::api::accounts_detail
