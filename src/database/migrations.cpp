#include "migrations_internal.hpp"
#include "connection_internal.hpp"
#include "dc24h/database/migrations.hpp"

#include <openssl/sha.h>

#include <algorithm>
#include <array>
#include <string>
#include <utility>

namespace dc24h::database {
namespace {
const char* diagnostic(MigrationErrorKind kind) noexcept {
    switch (kind) {
    case MigrationErrorKind::catalog: return "Invalid database migration catalog";
    case MigrationErrorKind::lock_unavailable: return "Database migration lock unavailable";
    case MigrationErrorKind::lock_release: return "Database migration lock release could not be confirmed";
    case MigrationErrorKind::history: return "Database migration history mismatch";
    case MigrationErrorKind::dirty: return "Database migration requires operator recovery";
    case MigrationErrorKind::schema: return "Database migration metadata schema mismatch";
    }
    return "Database migration history mismatch";
}
[[noreturn]] void fail(MigrationErrorKind kind) { throw MigrationError(kind); }
std::string digest(std::string_view value) {
    std::array<unsigned char, SHA256_DIGEST_LENGTH> bytes{};
    SHA256(reinterpret_cast<const unsigned char*>(value.data()), value.size(), bytes.data());
    constexpr char hex[] = "0123456789abcdef";
    std::string result;
    result.reserve(64);
    for (const auto byte : bytes) { result += hex[byte >> 4]; result += hex[byte & 15]; }
    return result;
}
enum class Registry { missing, baseline, journaled };

Registry registry_shape(Connection& c) {
    const auto table = c.query("SELECT TABLE_TYPE,ENGINE FROM information_schema.tables "
        "WHERE BINARY TABLE_SCHEMA=BINARY DATABASE() AND BINARY TABLE_NAME='dc24h_schema_migrations'",
        {}, QueryLimits{1,2,64,128});
    if (table.rows.empty()) { return Registry::missing; }
    if (table.rows.front() != Row{"BASE TABLE", "InnoDB"}) { fail(MigrationErrorKind::schema); }
    const auto columns = c.query("SELECT COLUMN_NAME,DATA_TYPE,COLUMN_TYPE,IS_NULLABLE,CHARACTER_SET_NAME,COLLATION_NAME,"
        "CHARACTER_MAXIMUM_LENGTH,COLUMN_DEFAULT,EXTRA FROM information_schema.columns "
        "WHERE BINARY TABLE_SCHEMA=BINARY DATABASE() AND BINARY TABLE_NAME='dc24h_schema_migrations' "
        "ORDER BY ORDINAL_POSITION LIMIT 6", {}, QueryLimits{6,9,4096,32768});
    if (columns.rows.size() != 4 && columns.rows.size() != 5) { fail(MigrationErrorKind::schema); }
    constexpr std::array<std::string_view,5> names{"version","name","checksum","applied_at","state"};
    for (std::size_t i = 0; i < columns.rows.size(); ++i) {
        const auto& row = columns.rows[i];
        if (row[0] != names[i] || row[3] != "NO" || row[8] != "") { fail(MigrationErrorKind::schema); }
        if (i == 0) {
            if (row[1] != "int" || (row[2] != "int(10) unsigned" && row[2] != "int unsigned") || row[7]) {
                fail(MigrationErrorKind::schema);
            }
        } else if (i == 3) {
            if (row[2] != "timestamp" || row[7] != "current_timestamp()") { fail(MigrationErrorKind::schema); }
        } else {
            const auto length = i == 1 ? "128" : i == 2 ? "64" : "16";
            if (row[1] != (i == 2 ? "char" : "varchar") || row[4] != "ascii" || row[5] != "ascii_bin" || row[6] != length) {
                fail(MigrationErrorKind::schema);
            }
            if (i == 4 && row[7] != "'applied'" && row[7] != "applied") { fail(MigrationErrorKind::schema); }
            if (i != 4 && row[7]) { fail(MigrationErrorKind::schema); }
        }
    }
    const auto keys = c.query("SELECT INDEX_NAME,NON_UNIQUE,SEQ_IN_INDEX,COLUMN_NAME,SUB_PART,INDEX_TYPE,COLLATION "
        "FROM information_schema.statistics WHERE BINARY TABLE_SCHEMA=BINARY DATABASE() "
        "AND BINARY TABLE_NAME='dc24h_schema_migrations' LIMIT 2", {}, QueryLimits{2,7,64,896});
    if (keys.rows.size() != 1 || keys.rows.front() != Row{"PRIMARY", "0", "1", "version", std::nullopt, "BTREE", "A"} ||
        c.scalar("SELECT COUNT(*) FROM information_schema.table_constraints WHERE BINARY TABLE_SCHEMA=BINARY DATABASE() "
            "AND BINARY TABLE_NAME='dc24h_schema_migrations' AND CONSTRAINT_TYPE<>'PRIMARY KEY'") != "0") {
        fail(MigrationErrorKind::schema);
    }
    return columns.rows.size() == 5 ? Registry::journaled : Registry::baseline;
}

MigrationStatus read_history(Connection& c, std::span<const detail::Entry> entries) {
    const auto latest = static_cast<unsigned int>(entries.size());
    MigrationStatus status{0, latest, latest, false};
    const auto shape = registry_shape(c);
    if (shape == Registry::missing) {
        // An existing hub schema without its ledger is not an empty installation.
        if (c.scalar("SELECT COUNT(*) FROM information_schema.tables WHERE BINARY TABLE_SCHEMA=BINARY DATABASE() "
                "AND TABLE_NAME IN ('dc24h_accounts','dc24h_account_credentials','dc24h_account_identities',"
                "'dc24h_account_adc_credentials','dc24h_bans','dc24h_audit_events','dc24h_live_kick_audit',"
                "'dc24h_live_kick_details','dc24h_ban_requests','dc24h_ban_replacements','dc24h_ban_plans',"
                "'dc24h_ban_reviews','dc24h_account_restrictions','dc24h_moderation_cases','dc24h_moderation_case_events',"
                "'dc24h_moderation_settings','dc24h_moderation_redirects','dc24h_moderation_duties','dc24h_ban_ip_exceptions',"
                "'dc24h_moderation_mail_preferences','dc24h_moderation_mail')") != "0") {
            fail(MigrationErrorKind::history);
        }
        return status;
    }
    const auto history = c.query(shape == Registry::journaled ?
        "SELECT version,name,checksum,state FROM dc24h_schema_migrations ORDER BY version LIMIT 129" :
        "SELECT version,name,checksum,'applied' FROM dc24h_schema_migrations ORDER BY version LIMIT 129",
        {}, QueryLimits{129,4,128,65536});
    if (history.rows.size() > entries.size()) { fail(MigrationErrorKind::history); }
    if (shape == Registry::baseline && history.rows.size() > 1) { fail(MigrationErrorKind::schema); }
    for (std::size_t i = 0; i < history.rows.size(); ++i) {
        const auto& row = history.rows[i];
        const auto& info = entries[i].info;
        if (row[0] != std::to_string(info.version) || row[1] != info.name || row[2] != info.checksum) { fail(MigrationErrorKind::history); }
        if (row[3] == "applying" && i >= 2 && i + 1 == history.rows.size()) { status.dirty = true; }
        else if (row[3] == "applied") { ++status.current_version; }
        else { fail(MigrationErrorKind::history); }
    }
    // The DDL itself is durable evidence of an interrupted bootstrap or lost
    // history. Only a genuinely absent registry can start from version zero.
    status.dirty = status.dirty || history.rows.empty() ||
        (shape == Registry::journaled && status.current_version == 1);
    status.pending -= status.current_version;
    return status;
}
std::string lock_name(Connection& c) {
    const auto name = c.scalar("SELECT DATABASE()");
    if (!name) { fail(MigrationErrorKind::schema); }
    return "dc24h:" + digest(*name).substr(0,52);
}
} // namespace

MigrationError::MigrationError(MigrationErrorKind kind) : std::runtime_error(diagnostic(kind)), kind_(kind) {}

namespace detail {
SchemaLock::SchemaLock(Connection& connection)
    : connection_(connection), parameters_{lock_name(connection)} {
    if (connection_.scalar("SELECT IS_USED_LOCK(?) = CONNECTION_ID()", parameters_) == "1") {
        fail(MigrationErrorKind::lock_unavailable);
    }
    Cell acquired;
    try { acquired = connection_.scalar("SELECT GET_LOCK(?, 0)", parameters_); }
    catch (...) { connection_.discard(); throw; }
    if (acquired != "1") { fail(MigrationErrorKind::lock_unavailable); }
    held_ = true;
}
SchemaLock::~SchemaLock() {
    // When unwinding, preserve the original failure. release() retires any
    // session whose lock release cannot be confirmed.
    try { release(); } catch (...) {}
}
void SchemaLock::verify() {
    if (connection_.scalar("SELECT IS_USED_LOCK(?) = CONNECTION_ID()", parameters_) != "1") {
        fail(MigrationErrorKind::lock_unavailable);
    }
}
void SchemaLock::release() {
    if (!std::exchange(held_, false)) { return; }
    try {
        if (connection_.scalar("SELECT RELEASE_LOCK(?)", parameters_) == "1") { return; }
    } catch (...) {
        // A failed acknowledgement leaves ownership uncertain.
    }
    connection_.discard();
    fail(MigrationErrorKind::lock_release);
}

void validate_catalog(std::span<const Entry> entries) {
    if (entries.size() < 2 || entries.size() > 128) { fail(MigrationErrorKind::catalog); }
    for (std::size_t i = 0; i < entries.size(); ++i) {
        const auto& entry = entries[i];
        const auto& info = entry.info;
        if (info.version != i + 1 || info.name.empty() || info.name.size() > 128 ||
            info.name.front() < 'a' || info.name.front() > 'z' ||
            !std::all_of(info.name.begin(),info.name.end(),[](char x) { return (x >= 'a' && x <= 'z') || (x >= '0' && x <= '9') || x == '_'; }) ||
            entry.statements.empty() || entry.statements.size() > 32) { fail(MigrationErrorKind::catalog); }
        std::string input;
        for (const auto sql : entry.statements) {
            if (sql.empty() || sql.size() > max_sql_bytes || sql.find('\0') != std::string_view::npos) { fail(MigrationErrorKind::catalog); }
            if (entry.statements.size() > 1) { input += std::to_string(sql.size()) + ':'; }
            input += sql;
        }
        if (digest(input) != info.checksum) { fail(MigrationErrorKind::catalog); }
    }
    // These are the only retryable bootstrap steps, never application SQL.
    if (entries[0].info.name != "schema_migrations" || entries[1].info.name != "migration_state" ||
        entries[0].statements.size() != 1 || entries[1].statements.size() != 1) { fail(MigrationErrorKind::catalog); }
}
MigrationStatus inspect(Connection& c, std::span<const Entry> entries) {
    if (c.in_transaction()) { throw Error(ErrorKind::transaction, Operation::begin); }
    const OperationBudget budget(c);
    validate_catalog(entries);
    return read_history(c, entries);
}
unsigned int run(Connection& c, std::span<const Entry> entries) {
    if (c.in_transaction()) { throw Error(ErrorKind::transaction, Operation::begin); }
    const OperationBudget budget(c);
    validate_catalog(entries);
    SchemaLock lock(c);
    auto history = read_history(c, entries);
    if (history.dirty) { fail(MigrationErrorKind::dirty); }
    unsigned int applied = 0;
    for (std::size_t i = history.current_version; i < entries.size(); ++i) {
        const auto& entry = entries[i];
        const auto version = std::to_string(entry.info.version);
        const std::vector<std::string> identity{version,std::string(entry.info.name),std::string(entry.info.checksum)};
        lock.verify();
        if (i >= 2) {
            // Durable intent precedes DDL; errors or lost acknowledgements leave
            // a dirty row. Never retry arbitrary SQL after a partial migration.
            c.execute("INSERT INTO dc24h_schema_migrations(version,name,checksum,state) VALUES (?,?,?,'applying')", identity);
        }
        for (const auto sql : entry.statements) { lock.verify(); c.execute(sql); }
        lock.verify();
        if (i < 2) {
            if (registry_shape(c) != (i == 0 ? Registry::baseline : Registry::journaled)) {
                fail(MigrationErrorKind::schema);
            }
            c.execute("INSERT INTO dc24h_schema_migrations(version,name,checksum) VALUES (?,?,?)", identity);
        } else {
            const auto done = c.execute_prepared("UPDATE dc24h_schema_migrations SET state='applied',applied_at=CURRENT_TIMESTAMP WHERE version=? AND state='applying'",
                                                  {static_cast<std::uint64_t>(entry.info.version)});
            if (done.affected_rows != 1) { fail(MigrationErrorKind::history); }
        }
        // Validate metadata structure and the entire prefix after every step.
        history = read_history(c, entries);
        if (history.dirty || history.current_version != i + 1) { fail(MigrationErrorKind::history); }
        ++applied;
    }
    lock.release();
    return applied;
}
} // namespace detail
std::vector<MigrationInfo> migration_catalog() {
    std::vector<MigrationInfo> result;
    for (const auto& entry : detail::builtin_migrations) { result.push_back(entry.info); }
    return result;
}
MigrationStatus inspect_migrations(Connection& c) { return detail::inspect(c,detail::builtin_migrations); }
unsigned int migrate(Connection& c) { return detail::run(c,detail::builtin_migrations); }
} // namespace dc24h::database
