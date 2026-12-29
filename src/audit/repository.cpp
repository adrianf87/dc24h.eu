#include "dc24h/audit/repository.hpp"
#include <array>
#include <charconv>
#include <limits>

namespace dc24h::audit {
namespace {
[[noreturn]] void fail(ErrorKind kind) { throw Error(kind); }
constexpr auto maximum = std::uint64_t(std::numeric_limits<std::int64_t>::max());
constexpr std::array<std::string_view,15> actions{
    "accounts.create","accounts.activate","accounts.disable","accounts.password","accounts.reset","accounts.role",
    "ownership.bootstrap","ownership.transfer","bans.create","bans.revoke","configuration.write","configuration.restore",
    "hub.start","hub.stop","hub.restart"};
bool identifier(std::uint64_t value) noexcept { return value && value <= maximum; }
std::string_view target_for(std::string_view action) noexcept {
    if (action.starts_with("bans.")) { return "ban"; }
    if (action.starts_with("configuration.")) { return "configuration"; }
    if (action.starts_with("hub.")) { return "service"; }
    return "account";
}
std::uint64_t number(const database::Cell& cell) {
    if (!cell || cell->empty() || cell->size() > 20) { fail(ErrorKind::invalid_record); }
    std::uint64_t value{};
    const auto [end,error] = std::from_chars(cell->data(), cell->data()+cell->size(), value);
    if (error != std::errc{} || end != cell->data()+cell->size() || std::to_string(value) != *cell || !identifier(value)) {
        fail(ErrorKind::invalid_record);
    }
    return value;
}
std::int64_t timestamp(const database::Cell& cell) {
    if (!cell || cell->empty() || cell->size() > 12) { fail(ErrorKind::invalid_record); }
    std::int64_t value{};
    const auto [end,error] = std::from_chars(cell->data(), cell->data()+cell->size(), value);
    if (error != std::errc{} || end != cell->data()+cell->size() || std::to_string(value) != *cell || value < 0 || value > 253402300799) {
        fail(ErrorKind::invalid_record);
    }
    return value;
}
}
bool known_action(std::string_view action) noexcept {
    for (const auto key : actions) { if (key == action) { return true; } }
    return false;
}
const char* Error::what() const noexcept {
    switch (kind_) {
    case ErrorKind::invalid_input: return "Invalid audit request";
    case ErrorKind::schema: return "Audit history requires the current schema";
    case ErrorKind::invalid_record: return "Invalid stored audit event";
    }
    return "Invalid audit request";
}
void Repository::require_schema() {
    const auto status = database::inspect_migrations(connection_);
    if (status.dirty || status.pending || status.current_version < 9) { fail(ErrorKind::schema); }
    if (connection_.scalar("SELECT ENGINE FROM information_schema.tables WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='dc24h_audit_events'") != "InnoDB") {
        fail(ErrorKind::schema);
    }
    const auto columns = connection_.query(
        "SELECT COLUMN_NAME,DATA_TYPE,IS_NULLABLE,CHARACTER_MAXIMUM_LENGTH,EXTRA,COLUMN_TYPE FROM information_schema.columns "
        "WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='dc24h_audit_events' ORDER BY ORDINAL_POSITION", {}, {7,6,128,4096});
    constexpr std::array<std::string_view,7> names{"id","occurred_at","action","actor_id","target_kind","target_id","outcome"};
    if (columns.rows.size() != names.size()) { fail(ErrorKind::schema); }
    for (std::size_t i = 0; i < names.size(); ++i) {
        const auto& row = columns.rows[i];
        const bool bytes = i == 2 || i == 4 || i == 6;
        if (row[0] != names[i] || row[1] != (bytes ? "varbinary" : "bigint") || row[2] != "NO" || row[4] != (i == 0 ? "auto_increment" : "") ||
            (bytes && row[3] != (i == 2 ? "32" : "16")) || (!bytes && (!row[5] || row[5]->find("unsigned") != std::string::npos))) {
            fail(ErrorKind::schema);
        }
    }
    if (connection_.scalar("SELECT COUNT(*) FROM information_schema.key_column_usage WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='dc24h_audit_events' AND CONSTRAINT_NAME='dc24h_audit_events_actor' AND COLUMN_NAME='actor_id' AND REFERENCED_TABLE_SCHEMA=DATABASE() AND REFERENCED_TABLE_NAME='dc24h_accounts' AND REFERENCED_COLUMN_NAME='id'") != "1" ||
        connection_.scalar("SELECT COUNT(*) FROM information_schema.statistics WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='dc24h_audit_events' AND INDEX_NAME='PRIMARY' AND COLUMN_NAME='id' AND NON_UNIQUE=0 AND SEQ_IN_INDEX=1 AND SUB_PART IS NULL") != "1") {
        fail(ErrorKind::schema);
    }
}
void Repository::append_in_transaction(std::string_view action, std::uint64_t actor, std::string_view target_kind,
    std::uint64_t target, std::int64_t occurred_at) {
    if (!connection_.in_transaction()) { throw database::Error(database::ErrorKind::transaction, database::Operation::begin); }
    if (!known_action(action) || target_kind != target_for(action) || target_kind == "service" ||
        (target_kind == "configuration" && target != 1) || !identifier(actor) || !identifier(target) ||
        occurred_at < 0 || occurred_at > 253402300799) { fail(ErrorKind::invalid_input); }
    database::Parameters values;
    values.reserve(5);
    values.emplace_back(occurred_at);
    values.emplace_back(std::string(action));
    values.emplace_back(actor);
    values.emplace_back(std::string(target_kind));
    values.emplace_back(target);
    const auto written = connection_.execute_prepared(
        "INSERT INTO dc24h_audit_events(occurred_at,action,actor_id,target_kind,target_id,outcome) VALUES (?,?,?,?,?,'succeeded')",
        values);
    if (written.affected_rows != 1 || !written.insert_id) { fail(ErrorKind::invalid_record); }
}
std::uint64_t Repository::begin_configuration(std::string_view action, std::uint64_t actor, std::int64_t occurred_at) {
    if (connection_.in_transaction() || (action != "configuration.write" && action != "configuration.restore") ||
        !identifier(actor) || occurred_at < 0 || occurred_at > 253402300799) { fail(ErrorKind::invalid_input); }
    require_schema();
    const auto status = database::inspect_migrations(connection_);
    if (status.current_version < 10 || status.pending || status.dirty) { fail(ErrorKind::schema); }
    const auto result = connection_.execute_prepared(
        "INSERT INTO dc24h_audit_events(occurred_at,action,actor_id,target_kind,target_id,outcome) "
        "VALUES (?,?,?,'configuration',1,'started')",
        {occurred_at,std::string(action),actor});
    if (result.affected_rows != 1 || !identifier(result.insert_id)) { fail(ErrorKind::invalid_record); }
    return result.insert_id;
}
void Repository::finish_configuration(std::uint64_t event_id, std::uint64_t actor, bool succeeded) {
    if (connection_.in_transaction() || !identifier(event_id) || !identifier(actor)) { fail(ErrorKind::invalid_input); }
    const auto result = connection_.execute_prepared(
        "UPDATE dc24h_audit_events SET outcome=? WHERE id=? AND actor_id=? "
        "AND target_kind='configuration' AND outcome='started'",
        {std::string(succeeded ? "succeeded" : "failed"),event_id,actor});
    if (result.affected_rows != 1) { fail(ErrorKind::invalid_record); }
}
std::uint64_t Repository::begin_service(std::string_view action, std::uint64_t actor, std::int64_t occurred_at) {
    if (connection_.in_transaction() || (action!="hub.start"&&action!="hub.stop"&&action!="hub.restart") ||
        !identifier(actor) || occurred_at < 0 || occurred_at > 253402300799) { fail(ErrorKind::invalid_input); }
    require_schema();
    const auto status=database::inspect_migrations(connection_);
    if(status.current_version<11||status.pending||status.dirty){fail(ErrorKind::schema);}
    const auto result=connection_.execute_prepared(
        "INSERT INTO dc24h_audit_events(occurred_at,action,actor_id,target_kind,target_id,outcome) "
        "VALUES (?,?,?,'service',1,'started')",{occurred_at,std::string(action),actor});
    if(result.affected_rows!=1||!identifier(result.insert_id)){fail(ErrorKind::invalid_record);}
    return result.insert_id;
}
void Repository::finish_service(std::uint64_t event_id, std::uint64_t actor, bool succeeded) {
    if(connection_.in_transaction()||!identifier(event_id)||!identifier(actor)){fail(ErrorKind::invalid_input);}
    const auto result=connection_.execute_prepared(
        "UPDATE dc24h_audit_events SET outcome=? WHERE id=? AND actor_id=? "
        "AND target_kind='service' AND outcome='started'",
        {std::string(succeeded?"succeeded":"failed"),event_id,actor});
    if(result.affected_rows!=1){fail(ErrorKind::invalid_record);}
}
std::uint64_t Repository::begin_kick(std::uint64_t actor,std::uint64_t target,std::int64_t occurred_at) {
    if (connection_.in_transaction()) { fail(ErrorKind::invalid_input); }
    require_kick_schema();
    return insert_kick(actor, target, occurred_at);
}
void Repository::require_kick_schema() {
    const auto status=database::inspect_migrations(connection_);
    if (status.current_version < 14 || status.pending || status.dirty ||
        connection_.scalar("SELECT ENGINE FROM information_schema.tables WHERE TABLE_SCHEMA=DATABASE() "
                           "AND TABLE_NAME='dc24h_live_kick_audit'") != "InnoDB") { fail(ErrorKind::schema); }
}
std::uint64_t Repository::insert_kick(std::uint64_t actor, std::uint64_t target, std::int64_t occurred_at) {
    if(!identifier(actor)||!identifier(target)||occurred_at<0||occurred_at>253402300799){fail(ErrorKind::invalid_input);}
    const auto result=connection_.execute_prepared(
        "INSERT INTO dc24h_live_kick_audit(occurred_at,actor_id,target_id,outcome) VALUES (?,?,?,'started')",
        {occurred_at,actor,target});
    if(result.affected_rows!=1||!identifier(result.insert_id)){fail(ErrorKind::invalid_record);}
    return result.insert_id;
}
void Repository::finish_kick(std::uint64_t event_id,std::uint64_t actor,bool succeeded) {
    if(connection_.in_transaction()||!identifier(event_id)||!identifier(actor)){fail(ErrorKind::invalid_input);}
    const auto result=connection_.execute_prepared(
        "UPDATE dc24h_live_kick_audit SET outcome=? WHERE id=? AND actor_id=? AND outcome='started'",
        {std::string(succeeded?"succeeded":"failed"),event_id,actor});
    if(result.affected_rows!=1){fail(ErrorKind::invalid_record);}
}
namespace {
constexpr std::string_view kick_select =
    "SELECT k.id,k.actor_id,k.target_id,k.occurred_at,k.outcome,d.source,d.instance,d.operation_id,"
    "d.category,d.public_reason,d.staff_note,d.result,d.resolved_at,d.target_kind,d.target_subject,d.rule_version,d.rule_reference,"
    "d.operation_kind,d.operation_reference "
    "FROM dc24h_live_kick_audit k LEFT JOIN dc24h_live_kick_details d ON d.kick_id=k.id";
constexpr database::QueryLimits kick_one{1, 19, 512, 2048};
KickEvent kick_event(const database::Row& row) {
    if (row.size() != 19 || !row[4] || (*row[4] != "started" && *row[4] != "succeeded" && *row[4] != "failed")) {
        fail(ErrorKind::invalid_record);
    }
    return {number(row[0]), number(row[1]), number(row[2]), timestamp(row[3]), *row[4], row[11].value_or(""),
        row[12] ? std::optional{timestamp(row[12])} : std::nullopt,
        {row[5].value_or(""), row[6].value_or(""), row[7].value_or(""), row[8].value_or(""),
         row[9].value_or(""), row[10].value_or(""), row[13].value_or(""), row[14].value_or(""),
         row[15].value_or(""), row[16].value_or(""), row[17].value_or(""), row[18].value_or("")}};
}
}

std::optional<KickEvent> Repository::kick(std::uint64_t event) {
    if (!identifier(event)) { fail(ErrorKind::invalid_input); }
    const auto rows = connection_.query(std::string(kick_select) + " WHERE k.id=?", {event}, kick_one);
    return rows.rows.empty() ? std::nullopt : std::optional{kick_event(rows.rows.front())};
}

std::optional<KickEvent> Repository::kick_operation(std::uint64_t actor, std::string_view operation) {
    if (!identifier(actor) || operation.size() != 36) { fail(ErrorKind::invalid_input); }
    const auto rows = connection_.query(std::string(kick_select) + " WHERE d.actor_id=? AND d.operation_id=?",
        {actor, std::string(operation)}, kick_one);
    return rows.rows.empty() ? std::nullopt : std::optional{kick_event(rows.rows.front())};
}
std::optional<std::string> Repository::batch_binding(std::uint64_t actor, std::string_view batch) {
    if (!identifier(actor) || batch.size() != 36) { fail(ErrorKind::invalid_input); }
    return connection_.scalar("SELECT MAX(operation_reference) FROM dc24h_live_kick_details "
        "WHERE actor_id=? AND operation_kind='batch' AND operation_reference LIKE ?",
        {std::to_string(actor),std::string(batch) + ":%"});
}

std::pair<KickEvent, bool> Repository::begin_kick(std::uint64_t actor, std::uint64_t target,
    std::int64_t occurred_at, const KickDetails& details) {
    if ((details.source != "adc" && details.source != "webadmin") || details.instance.size() != 32 ||
        (!details.operation.empty() && details.operation.size() != 36) || details.category.size() > 24 ||
        details.reason.size() > 256 || details.note.size() > 512 || details.target_kind.size() > 16 ||
        details.target_subject.size() > 64 || details.rule_version.size() > 32 || details.rule_reference.size() > 64 ||
        details.operation_kind.size() > 16 || details.operation_reference.size() > 104) {
        fail(ErrorKind::invalid_input);
    }
    require_kick_schema();
    auto transaction = connection_.transaction();
    if (!details.operation.empty()) {
        // Serialize reuse of an operation ID across connections for the same actor.
        if (connection_.query("SELECT id FROM dc24h_accounts WHERE id=? FOR UPDATE",{actor},{1,1,32,64}).rows.empty()) {
            fail(ErrorKind::invalid_input);
        }
        if (auto existing = kick_operation(actor, details.operation)) {
            transaction.commit();
            return {std::move(*existing), false};
        }
    }
    const auto id = insert_kick(actor, target, occurred_at);
    const auto written = connection_.execute_prepared(
        "INSERT INTO dc24h_live_kick_details(kick_id,actor_id,operation_id,instance,source,category,public_reason,staff_note,"
        "target_kind,target_subject,rule_version,rule_reference,operation_kind,operation_reference) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", {id, actor,
        details.operation.empty() ? database::Parameter{nullptr} : database::Parameter{details.operation},
        details.instance, details.source, details.category, details.reason, details.note,
        details.target_kind, details.target_subject, details.rule_version, details.rule_reference,
        details.operation_kind, details.operation_reference});
    if (written.affected_rows != 1) { fail(ErrorKind::invalid_record); }
    transaction.commit();
    return {KickEvent{id, actor, target, occurred_at, "started", {}, {}, details}, true};
}

void Repository::finish_kick(std::uint64_t event, std::uint64_t actor, std::string_view result,
    std::int64_t resolved_at) {
    if (!identifier(event) || !identifier(actor) || result.empty() || result.size() > 24 ||
        resolved_at < 0 || resolved_at > 253402300799) { fail(ErrorKind::invalid_input); }
    auto transaction = connection_.transaction();
    if (connection_.execute_prepared(
            "UPDATE dc24h_live_kick_audit SET outcome=? WHERE id=? AND actor_id=? AND outcome='started'",
            {std::string(result == "closing" ? "succeeded" : "failed"), event, actor}).affected_rows != 1 ||
        connection_.execute_prepared("UPDATE dc24h_live_kick_details SET result=?,resolved_at=? WHERE kick_id=?",
            {std::string(result), resolved_at, event}).affected_rows != 1) { fail(ErrorKind::invalid_record); }
    transaction.commit();
}

KickPage Repository::kicks(const KickQuery& query) {
    if (query.before > maximum || query.actor > maximum || query.since < 0 || query.until < 0 ||
        (query.until != 0 && query.until <= query.since)) { fail(ErrorKind::invalid_input); }
    database::Parameters params;
    std::string sql = std::string(kick_select) + " WHERE k.occurred_at>=?";
    params.emplace_back(query.since);
    if (query.before) { sql += " AND k.id<?"; params.emplace_back(query.before); }
    if (query.until) { sql += " AND k.occurred_at<?"; params.emplace_back(query.until); }
    if (query.actor) { sql += " AND k.actor_id=?"; params.emplace_back(query.actor); }
    if (!query.outcome.empty()) { sql += " AND k.outcome=?"; params.emplace_back(std::string(query.outcome)); }
    if (!query.source.empty()) { sql += " AND d.source=?"; params.emplace_back(std::string(query.source)); }
    if (!query.category.empty()) { sql += " AND d.category=?"; params.emplace_back(std::string(query.category)); }
    const auto rows = connection_.query(sql + " ORDER BY k.id DESC LIMIT 17", params, {17, 19, 512, 32768});
    KickPage page;
    for (const auto& row : rows.rows) { page.events.push_back(kick_event(row)); }
    if (page.events.size() > page_size) {
        page.events.pop_back();
        page.next_before = page.events.back().id;
    }
    return page;
}
Page Repository::list(std::uint64_t after) {
    if (after > maximum) { fail(ErrorKind::invalid_input); }
    require_schema();
    const auto rows = connection_.query(
        "SELECT id,occurred_at,action,actor_id,target_kind,target_id,outcome FROM dc24h_audit_events WHERE id>? ORDER BY id LIMIT ?",
        {after, static_cast<std::uint64_t>(page_size + 1)}, {page_size + 1,7,64,8192});
    Page page;
    page.events.reserve(rows.rows.size());
    for (const auto& row : rows.rows) {
        if (row.size() != 7 || !row[2] || !known_action(*row[2]) || !row[4] || !row[6]) {
            fail(ErrorKind::invalid_record);
        }
        const auto kind = target_for(*row[2]);
        const bool singleton = kind == "configuration" || kind == "service";
        if (*row[4] != kind || (singleton && row[5] != "1") ||
            (*row[6] != "succeeded" && !(singleton && (*row[6] == "started" || *row[6] == "failed")))) {
            fail(ErrorKind::invalid_record);
        }
        Event event{number(row[0]), timestamp(row[1]), *row[2], number(row[3]), *row[4], number(row[5]), *row[6]};
        if (event.id <= (page.events.empty() ? after : page.events.back().id)) { fail(ErrorKind::invalid_record); }
        page.events.push_back(std::move(event));
    }
    if (page.events.size() > page_size) {
        page.events.pop_back();
        page.next_after = page.events.back().id;
    }
    return page;
}
} // namespace dc24h::audit
