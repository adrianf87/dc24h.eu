#include "backup/destination.hpp"
#include "migrations_internal.hpp"
#include "dc24h/database/migrations.hpp"
#include <openssl/sha.h>

#include <array>
#include <chrono>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <iostream>
#include <source_location>
#include <thread>

namespace {
using namespace dc24h::database;
using detail::Entry;
void require(bool value, std::source_location location = std::source_location::current()) {
    if (!value) { throw std::runtime_error("Migration assertion failed at line " + std::to_string(location.line())); }
}
template<class F> void rejects(MigrationErrorKind kind, F&& f, std::source_location location = std::source_location::current()) {
    try { f(); } catch (const MigrationError& e) { require(e.kind() == kind,location); return; }
    require(false,location);
}
std::string checksum(std::span<const std::string_view> sql) {
    std::string input, result;
    for (const auto text : sql) { if (sql.size() > 1) { input += std::to_string(text.size()) + ':'; } input += text; }
    std::array<unsigned char,SHA256_DIGEST_LENGTH> bytes{};
    SHA256(reinterpret_cast<const unsigned char*>(input.data()),input.size(),bytes.data());
    constexpr char hex[] = "0123456789abcdef";
    for (const auto b : bytes) { result += hex[b >> 4]; result += hex[b & 15]; }
    return result;
}
void verify_legacy_archives() {
    namespace fs = std::filesystem;
    using namespace dc24h::database::backup_detail;
    auto directory = (fs::temp_directory_path() / "dc24h-backup-verify-XXXXXX").string();
    require(::mkdtemp(directory.data()) != nullptr);
    struct Cleanup {
        fs::path directory;
        ~Cleanup() { std::error_code error; fs::remove_all(directory, error); }
    } cleanup{directory};

    const auto write_legacy = [&](std::string_view final_state) {
        const auto path = (cleanup.directory / final_state).string();
        Destination file(path);
        file.emit(magic.data(), magic.size());
        file.emit_u32(10); // Schema v13 shipped with the version 10 archive header.
        file.emit_u32(pre_moderation_table_count - 1);
        for (const auto& table : std::span(tables).first(pre_moderation_table_count - 1)) {
            file.emit_text(table.name);
            file.emit_u16(static_cast<std::uint16_t>(table.count));
            for (std::size_t column = 0; column < table.count; ++column) { file.emit_text(table.columns[column].name); }
            if (table.application) { file.emit_u32(0); continue; }
            file.emit_u32(13);
            for (const auto& entry : std::span(detail::builtin_migrations).first(13)) {
                const auto& migration = entry.info;
                const auto version = std::to_string(migration.version);
                for (std::string_view cell : {std::string_view(version), migration.name, migration.checksum,
                     std::string_view("2026-01-01 00:00:00"), migration.version == 13 ? final_state : "applied"}) {
                    file.emit_u8(1);
                    file.emit_u32(static_cast<std::uint32_t>(cell.size()));
                    file.emit(cell.data(), cell.size());
                }
            }
        }
        file.finish();
        file.publish();
        return path;
    };
    const auto clean = write_legacy("applied");
    const auto report = verify_backup(clean);
    require(report.schema_version == 13 && report.application_rows == 0 && report.bytes == fs::file_size(clean));
    const auto dirty = write_legacy("applying");
    rejects(MigrationErrorKind::history, [&] { (void)verify_backup(dirty); });
}

#include "database_migrations_tests_migration_locking.inc"
void compound_deadline(Connection& c, Options options) {
    constexpr std::array<std::string_view,3> delayed{
        "CREATE TABLE dc24h_timed_fixture(id INT) ENGINE=InnoDB", "DO SLEEP(0.6)", "DO SLEEP(0.6)"};
    const auto hash = checksum(delayed);
    const std::array<Entry,3> entries{detail::builtin_migrations[0], detail::builtin_migrations[1],
        Entry{{3, "test_timed", hash}, delayed}};
    options.timeout = 1;
    options.read_timeout = 5;
    Connection limited(options);
    try { (void)detail::run(limited, entries); require(false); }
    catch (const Error& error) { require(error.kind() == ErrorKind::connection && error.outcome_unknown()); }
    wait_for_schema_unlock(c);
    require(c.scalar("SELECT COUNT(*) FROM dc24h_timed_fixture") == "0");
    require(detail::inspect(c, entries).dirty);
    c.execute("DROP TABLE dc24h_timed_fixture");
    c.execute("DELETE FROM dc24h_schema_migrations WHERE version=3");
}
void future(Connection& c, const Options& options) {
    constexpr std::array<std::string_view,2> third{
        "CREATE TABLE dc24h_migration_fixture(value VARCHAR(64)) ENGINE=InnoDB",
        "INSERT INTO dc24h_migration_fixture VALUES ('Unicode ż; -- quote \'\' safe')"};
    constexpr std::array<std::string_view,2> fourth{
        "CREATE TABLE dc24h_partial_fixture(id INT) ENGINE=InnoDB",
        "INVALID SQL WITH PrivateMigrationToken"};
    const auto hash3 = checksum(third), hash4 = checksum(fourth);
    const std::array<Entry,4> entries{detail::builtin_migrations[0],detail::builtin_migrations[1],
        Entry{{3,"test_fixture",hash3},third},Entry{{4,"test_partial",hash4},fourth}};
    detail::validate_catalog(entries);
    require(detail::run(c,std::span(entries).first(3)) == 1);
    require(c.scalar("SELECT value FROM dc24h_migration_fixture") == "Unicode ż; -- quote ' safe");
    require(detail::run(c,std::span(entries).first(3)) == 0);
    rejects(MigrationErrorKind::history,[&] { (void)migrate(c); }); // older catalog refuses downgrade
    try { (void)detail::run(c,entries); require(false); }
    catch (const Error& e) { require(std::string_view(e.what()).find("PrivateMigrationToken") == std::string_view::npos); }
    const auto status = detail::inspect(c,entries);
    require(status.dirty && status.current_version == 3 && status.pending == 1);
    require(c.scalar("SELECT COUNT(*) FROM dc24h_partial_fixture") == "0");
    rejects(MigrationErrorKind::dirty,[&] { (void)detail::run(c,entries); });
    require(c.scalar("SELECT state FROM dc24h_schema_migrations WHERE version=4") == "applying");
    // Only fixture teardown reverses effects/deletes journal rows; the product
    // exposes no repair, mark-applied, down or retry-dirty action.
    c.execute("DROP TABLE dc24h_partial_fixture"); c.execute("DROP TABLE dc24h_migration_fixture");
    c.execute("DELETE FROM dc24h_schema_migrations WHERE version>=3");

    // Kill a real runner after durable intent and DDL, during its next step.
    constexpr std::array<std::string_view,2> interrupted{
        "CREATE TABLE dc24h_interrupted_fixture(id INT) ENGINE=InnoDB", "DO SLEEP(10)"};
    const auto hash = checksum(interrupted);
    const std::array<Entry,3> crash{entries[0],entries[1],Entry{{3,"test_interrupted",hash},interrupted}};
    Connection victim(options);
    const auto id = *victim.scalar("SELECT CONNECTION_ID()");
    std::exception_ptr error;
    std::jthread killer([&] {
        try {
            Connection control(options);
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
            while (control.scalar("SELECT COUNT(*) FROM information_schema.tables WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='dc24h_interrupted_fixture'") != "1") {
                require(std::chrono::steady_clock::now() < deadline);
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
            }
            require(control.scalar("SELECT state FROM dc24h_schema_migrations WHERE version=3") == "applying");
            control.execute("KILL CONNECTION " + id);
        } catch (...) { error = std::current_exception(); }
    });
    try { (void)detail::run(victim,crash); require(false); }
    catch (const Error& e) { require(e.kind() == ErrorKind::connection); }
    killer.join(); if (error) { std::rethrow_exception(error); }
    require(detail::inspect(c,crash).dirty);
    wait_for_schema_unlock(c);
    rejects(MigrationErrorKind::dirty,[&] { (void)detail::run(c,crash); });
    c.execute("DROP TABLE dc24h_interrupted_fixture");
    c.execute("DELETE FROM dc24h_schema_migrations WHERE version=3");
    require(migrate(c) == migration_catalog().size() - 2); // Restore the current catalog after the v2 fixture.
}
void adc_upgrade(Connection& c) {
    c.execute("INSERT INTO dc24h_accounts(name,role,status,created_at,updated_at) VALUES ('AdcMigrationSentinel','registered','disabled',1,1)");
    c.execute("INSERT INTO dc24h_account_credentials(account_id,verifier,created_at) SELECT id,'MigrationVerifierSentinel',1 FROM dc24h_accounts WHERE name='AdcMigrationSentinel'");
    const auto before = c.query("SELECT account_id,verifier,created_at FROM dc24h_account_credentials ORDER BY account_id");
    const auto applied = c.scalar("SELECT applied_at FROM dc24h_schema_migrations WHERE version=5");
    c.execute("DROP TABLE dc24h_account_adc_credentials");
    c.execute("DELETE FROM dc24h_schema_migrations WHERE version=6");
    const auto status = detail::inspect(c,std::span(detail::builtin_migrations).first(6));
    require(status.current_version == 5 && status.latest_version == 6 && status.pending == 1 && !status.dirty);
    require(detail::run(c,std::span(detail::builtin_migrations).first(6)) == 1 && detail::run(c,std::span(detail::builtin_migrations).first(6)) == 0);
    require(c.query("SELECT account_id,verifier,created_at FROM dc24h_account_credentials ORDER BY account_id").rows == before.rows);
    require(c.scalar("SELECT applied_at FROM dc24h_schema_migrations WHERE version=5") == applied);
    require(c.scalar("SELECT COUNT(*) FROM dc24h_account_adc_credentials") == "0");
    c.execute("DELETE FROM dc24h_schema_migrations WHERE version=6");
    try { (void)detail::run(c,std::span(detail::builtin_migrations).first(6)); require(false); } catch (const Error&) {}
    require(detail::inspect(c,std::span(detail::builtin_migrations).first(6)).dirty);
    rejects(MigrationErrorKind::dirty,[&] { (void)detail::run(c,std::span(detail::builtin_migrations).first(6)); });
    c.execute("DROP TABLE dc24h_account_adc_credentials");
    c.execute("DELETE FROM dc24h_schema_migrations WHERE version=6");
    require(detail::run(c,std::span(detail::builtin_migrations).first(6)) == 1);
}
void identity_upgrade(Connection& c) {
    c.execute("DROP TABLE dc24h_account_adc_credentials");
    c.execute("DELETE FROM dc24h_schema_migrations WHERE version=6");
    const auto catalog = std::span(detail::builtin_migrations).first(5);
    c.execute("INSERT INTO dc24h_accounts(name,role,status,created_at,updated_at) VALUES ('IdentityMigrationSentinel','registered','disabled',0,0)");
    const auto before = c.query("SELECT id,name,role,status,created_at,updated_at,last_login_at,revision FROM dc24h_accounts ORDER BY id");
    const auto applied = c.scalar("SELECT applied_at FROM dc24h_schema_migrations WHERE version=4");
    c.execute("DROP TABLE dc24h_account_identities");
    c.execute("DELETE FROM dc24h_schema_migrations WHERE version=5");
    const auto status = detail::inspect(c,catalog);
    require(status.current_version == 4 && status.latest_version == 5 && status.pending == 1 && !status.dirty);
    require(detail::run(c,catalog) == 1 && detail::run(c,catalog) == 0);
    require(c.query("SELECT id,name,role,status,created_at,updated_at,last_login_at,revision FROM dc24h_accounts ORDER BY id").rows == before.rows);
    require(c.scalar("SELECT applied_at FROM dc24h_schema_migrations WHERE version=4") == applied);
    require(c.scalar("SELECT COUNT(*) FROM dc24h_account_identities") == "0");
    c.execute("DELETE FROM dc24h_schema_migrations WHERE version=5");
    try { (void)detail::run(c,catalog); require(false); } catch (const Error&) {}
    require(detail::inspect(c,catalog).dirty);
    rejects(MigrationErrorKind::dirty,[&] { (void)detail::run(c,catalog); });
    c.execute("DROP TABLE dc24h_account_identities");
    c.execute("DELETE FROM dc24h_schema_migrations WHERE version=5");
    require(detail::run(c,catalog) == 1);
    require(detail::run(c,std::span(detail::builtin_migrations).first(6)) == 1); // Restore schema v6.
}
void credential_upgrade(Connection& c) {
    c.execute("DROP TABLE dc24h_account_adc_credentials");
    c.execute("DELETE FROM dc24h_schema_migrations WHERE version=6");
    const auto catalog = std::span(detail::builtin_migrations).first(4);
    // Preserve the historical v3-to-v4 fixture against its own exact catalog.
    c.execute("DROP TABLE dc24h_account_identities");
    c.execute("DELETE FROM dc24h_schema_migrations WHERE version=5");
    c.execute("INSERT INTO dc24h_accounts(name,role,status,created_at,updated_at,last_login_at) VALUES ('MigrationSentinel','moderator','disabled',7,8,7)");
    const auto before = c.query("SELECT id,name,role,status,created_at,updated_at,last_login_at,revision FROM dc24h_accounts WHERE name='MigrationSentinel'");
    const auto applied = c.scalar("SELECT applied_at FROM dc24h_schema_migrations WHERE version=3");
    c.execute("DROP TABLE dc24h_account_credentials");
    c.execute("DELETE FROM dc24h_schema_migrations WHERE version=4");
    const auto status = detail::inspect(c,catalog);
    require(status.current_version == 3 && status.latest_version == 4 && status.pending == 1 && !status.dirty);
    require(detail::run(c,catalog) == 1 && detail::run(c,catalog) == 0);
    require(c.query("SELECT id,name,role,status,created_at,updated_at,last_login_at,revision FROM dc24h_accounts WHERE name='MigrationSentinel'").rows == before.rows);
    require(c.scalar("SELECT applied_at FROM dc24h_schema_migrations WHERE version=3") == applied);
    require(c.scalar("SELECT COUNT(*) FROM dc24h_account_credentials") == "0");
    // Actual shipped v4 refuses to guess whether an existing table is safe.
    c.execute("DELETE FROM dc24h_schema_migrations WHERE version=4");
    try { (void)detail::run(c,catalog); require(false); } catch (const Error&) {}
    require(detail::inspect(c,catalog).dirty);
    rejects(MigrationErrorKind::dirty,[&] { (void)detail::run(c,catalog); });
    // Explicit fixture teardown, not a product repair/replay operation.
    c.execute("DROP TABLE dc24h_account_credentials");
    c.execute("DELETE FROM dc24h_schema_migrations WHERE version=4");
    require(detail::run(c,catalog) == 1);
    require(detail::run(c,std::span(detail::builtin_migrations).first(6)) == 2); // Restore mappings and ADC credentials.
}
void integration(const Options& options) {
    Connection c(options);
    // Upgrade v8 -> v13 without changing account or ban rows.
    const auto before_accounts=c.query("SELECT id,name,role,status,revision FROM dc24h_accounts ORDER BY id");
    const auto before_ban_rows=c.query("SELECT id,kind,subject,reason,created_at,expires_at,created_by,revoked_at,revoked_by,revision FROM dc24h_bans ORDER BY id");
    c.execute("DROP TABLE dc24h_moderation_mail,dc24h_moderation_mail_preferences,dc24h_ban_ip_exceptions,dc24h_moderation_case_events,dc24h_moderation_cases,dc24h_moderation_redirects,dc24h_moderation_duties,dc24h_moderation_settings,dc24h_account_restrictions,dc24h_ban_reviews,dc24h_ban_plans,dc24h_ban_replacements,dc24h_ban_requests,dc24h_live_kick_details");
    c.execute("DROP TABLE dc24h_live_kick_audit");
    c.execute("DROP TABLE dc24h_audit_events");c.execute("DELETE FROM dc24h_schema_migrations WHERE version>=9");
    const auto v13 = std::span(detail::builtin_migrations).first(13);
    require(detail::run(c,v13)==5&&detail::run(c,v13)==0);
    require(c.query("SELECT id,name,role,status,revision FROM dc24h_accounts ORDER BY id").rows==before_accounts.rows);
    require(c.query("SELECT id,kind,subject,reason,created_at,expires_at,created_by,revoked_at,revoked_by,revision FROM dc24h_bans ORDER BY id").rows==before_ban_rows.rows);
    require(c.scalar("SELECT COUNT(*) FROM dc24h_audit_events")=="0");
    const auto actor = c.execute_prepared(
        "INSERT INTO dc24h_accounts(name,role,status,created_at,updated_at) VALUES ('Audit migration','moderator','active',1,1)").insert_id;
    require(c.execute_prepared(
        "INSERT INTO dc24h_audit_events(id,occurred_at,action,actor_id,target_kind,target_id,outcome) VALUES "
        "(1,10,'accounts.create',?,'account',?,'succeeded'),"
        "(2,20,'users.kick',?,'session',101,'started'),"
        "(3,30,'users.kick',?,'session',102,'succeeded'),"
        "(4,40,'users.kick',?,'session',103,'failed')", {actor,actor,actor,actor,actor}).affected_rows == 4);
    const auto maintenance = c.query("SELECT * FROM dc24h_audit_events WHERE id=1").rows;
    const auto kicks = c.query("SELECT id,occurred_at,actor_id,target_id,outcome FROM dc24h_audit_events WHERE id>1 ORDER BY id").rows;
    require(migrate(c) == 2 && migrate(c) == 0);
    require(c.query("SELECT * FROM dc24h_audit_events").rows == maintenance);
    require(c.query("SELECT id,occurred_at,actor_id,target_id,outcome FROM dc24h_live_kick_audit ORDER BY id").rows == kicks);
    // Return to the v7 prefix so the role-constraint upgrade stays contiguous.
    c.execute("DROP TABLE dc24h_moderation_mail,dc24h_moderation_mail_preferences,dc24h_ban_ip_exceptions,dc24h_moderation_case_events,dc24h_moderation_cases,dc24h_moderation_redirects,dc24h_moderation_duties,dc24h_moderation_settings,dc24h_account_restrictions,dc24h_ban_reviews,dc24h_ban_plans,dc24h_ban_replacements,dc24h_ban_requests,dc24h_live_kick_details");
    c.execute("DROP TABLE dc24h_live_kick_audit");
    c.execute("DROP TABLE dc24h_audit_events");c.execute("DELETE FROM dc24h_schema_migrations WHERE version>=9");
    require(c.execute_prepared("DELETE FROM dc24h_accounts WHERE id=?", {actor}).affected_rows == 1);
    c.execute("DROP TABLE dc24h_bans");c.execute("DELETE FROM dc24h_schema_migrations WHERE version=8");
    // Preserve old account bytes through the v6 -> v7 constraint migration.
    c.execute("DELETE FROM dc24h_schema_migrations WHERE version=7");
    c.execute("ALTER TABLE dc24h_accounts DROP CONSTRAINT dc24h_accounts_role, ADD CONSTRAINT dc24h_accounts_role CHECK (role IN ('registered','moderator','administrator'))");
    for(const auto role:{"registered","moderator","administrator"}) {
        c.execute("INSERT INTO dc24h_accounts(name,role,status,created_at,updated_at) VALUES (?,?,'disabled',1,2)",{std::string("RoleLegacy_")+role,role});
    }
    const auto before_roles=c.query("SELECT id,name,role,status,created_at,updated_at,revision FROM dc24h_accounts ORDER BY id");
    require(detail::run(c,std::span(detail::builtin_migrations).first(7))==1);
    require(c.query("SELECT id,name,role,status,created_at,updated_at,revision FROM dc24h_accounts ORDER BY id").rows==before_roles.rows);
    for(const auto role:{"vip","operator","owner"}) {
        c.execute("INSERT INTO dc24h_accounts(name,role,status,created_at,updated_at) VALUES (?,?,'disabled',0,0)",{std::string("RoleUpgrade_")+role,role});
    }
    try{c.execute("INSERT INTO dc24h_accounts(name,role,status,created_at,updated_at) VALUES ('GuestForbidden','guest','disabled',0,0)");require(false);}catch(const Error& e){require(e.kind()==ErrorKind::constraint);}
    c.execute("DELETE FROM dc24h_accounts WHERE name IN ('RoleUpgrade_vip','RoleUpgrade_operator','RoleUpgrade_owner')");
    c.execute("DELETE FROM dc24h_schema_migrations WHERE version=7");
    c.execute("ALTER TABLE dc24h_accounts DROP CONSTRAINT dc24h_accounts_role, ADD CONSTRAINT dc24h_accounts_role CHECK (role IN ('registered','moderator','administrator'))");
    adc_upgrade(c);
    identity_upgrade(c);
    credential_upgrade(c);
    require(detail::run(c,std::span(detail::builtin_migrations).first(7))==1); // Restore the role catalog after historical-prefix tests.
    c.execute("DROP TABLE dc24h_account_adc_credentials");
    c.execute("DROP TABLE dc24h_account_identities");
    c.execute("DROP TABLE dc24h_account_credentials");
    c.execute("DROP TABLE dc24h_accounts");
    c.execute("DELETE FROM dc24h_schema_migrations WHERE version>=3");
    legacy(c); locking(c,options); compound_deadline(c, options); future(c,options);
    c.execute("DELETE FROM dc24h_schema_migrations");
    require(inspect_migrations(c).dirty);
    rejects(MigrationErrorKind::dirty, [&] { (void)migrate(c); });
    c.execute("DROP TABLE dc24h_schema_migrations");
    rejects(MigrationErrorKind::history, [&] { (void)migrate(c); });
    require(c.scalar("SELECT COUNT(*) FROM information_schema.tables WHERE TABLE_SCHEMA=DATABASE() "
        "AND TABLE_NAME='dc24h_schema_migrations'") == "0");
    c.execute("DROP TABLE dc24h_moderation_mail,dc24h_moderation_mail_preferences,dc24h_ban_ip_exceptions,dc24h_moderation_case_events,dc24h_moderation_cases,dc24h_moderation_redirects,dc24h_moderation_duties,dc24h_moderation_settings,dc24h_account_restrictions,dc24h_ban_reviews,dc24h_ban_plans,dc24h_ban_replacements,dc24h_ban_requests,dc24h_live_kick_details");
    c.execute("DROP TABLE dc24h_live_kick_audit");
    c.execute("DROP TABLE dc24h_audit_events");
    c.execute("DROP TABLE dc24h_bans");
    c.execute("DROP TABLE dc24h_account_adc_credentials");
    c.execute("DROP TABLE dc24h_account_identities");
    c.execute("DROP TABLE dc24h_account_credentials");
    c.execute("DROP TABLE dc24h_accounts");
    require(inspect_migrations(c).current_version == 0 && inspect_migrations(c).pending == 15);
    // Simulate interruption after the immutable v1 DDL and before its INSERT.
    c.execute(detail::builtin_migrations[0].statements.front());
    require(inspect_migrations(c).dirty);
    rejects(MigrationErrorKind::dirty, [&] { (void)migrate(c); });
    require(c.scalar("SELECT COUNT(*) FROM dc24h_schema_migrations") == "0");
    c.execute("DROP TABLE dc24h_schema_migrations");
    require(migrate(c) == 15 && migrate(c) == 0);
}
}
int main(int argc, char* argv[]) {
    try {
        if (argc == 1) { unit(); }
        else if (argc == 3) {
            Options options; options.enabled = true; options.socket = argv[1]; options.password_file = argv[2];
            integration(options);
        } else { throw std::runtime_error("Invalid migration test arguments"); }
        std::cout << "Database migration checks passed\n";
    } catch (const std::exception& error) { std::cerr << error.what() << '\n'; return 1; }
}
