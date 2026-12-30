#include "beta_recovery_fixtures.hpp"
#include "stage4_private_recovery.hpp"

#include <sys/stat.h>

using namespace beta_test;

namespace {
std::string replace_first(std::string text, std::string_view from, std::string_view to) {
    const auto offset = text.find(from);
    require(offset != text.npos, "Expected fixture fragment");
    text.replace(offset, from.size(), to);
    return text;
}

void check_paths(const OfflineRecoveryFixture& fixture, const fs::path& migrations) {
    const auto pair = fixture.load();
    const auto& root = fixture.root;
    const auto sql = root / "new-sql", state = root / "new-gateway";
    const auto result = pair.preflight(migrations, sql, state);
    require(result.at("verified_components") == 6 && result.at("sql_export_applied_migration_rows") == 11 &&
            result.at("sql_export_shape_checked") == true && result.at("sql_export_migration_identity_checked") == true &&
            result.at("fresh_targets_checked") == 2 && result.at("restore_performed") == false &&
            result.at("schema_v11_verified_after_import") == false && result.at("writers_quiescent_verified") == false &&
            result.dump().find("CREATE TABLE") == std::string::npos && result.dump().find(root.string()) == std::string::npos,
            "The preflight must expose only counts and qualified claims");
    const auto existing = root / "existing";
    private_directory(existing);
    write_private_file(existing / "sentinel", "keep-existing-records");
    for (const auto& destination : {existing, fixture.snapshot / "nested", fixture.pair / "nested"}) {
        rejects([&] { (void)pair.preflight(migrations, destination, state); });
    }
    require(read_file(existing / "sentinel") == "keep-existing-records", "Preflight modified an existing destination");
    const auto dangling = root / "dangling";
    fs::create_symlink(root / "does-not-exist", dangling);
    rejects([&] { (void)pair.preflight(migrations, dangling, state); });
    require(fs::is_symlink(dangling), "Preflight changed a dangling destination");
    rejects([&] { (void)pair.preflight(migrations, state, state / "inside"); });
    const auto parent = existing / "private-child";
    private_directory(parent);
    const auto alias = root / "indirect";
    fs::create_directory_symlink(existing, alias);
    rejects([&] { (void)pair.preflight(migrations, sql, alias / parent.filename() / "new-state"); }, "Unsafe private directory");
    require(!fs::exists(parent / "new-state") && !fs::exists(sql) && !fs::exists(state), "Preflight wrote a target");
}

void check_integrity(const OfflineRecoveryFixture& fixture, const fs::path& migrations) {
    const auto pair = fixture.load();
    const auto& root = fixture.root;
    const auto sql = root / "new-sql", state = root / "new-gateway";
    rejects([&] { (void)RecoveryPair(fixture.manifest, fixture.dump, fixture.snapshot, std::string(40, 'b')); },
            "different source commit");
    const auto contents = read_file(fixture.dump);
    write_private_file(fixture.dump, "changed SQL generation\n");
    rejects([&] { (void)pair.preflight(migrations, sql, state); }, "integrity");
    write_private_file(fixture.dump, contents);
    const auto replay = fixture.snapshot / "replay.jsonl";
    const auto saved = read_file(replay);
    fs::remove(replay);
    rejects([&] { (void)pair.preflight(migrations, sql, state); });
    write_private_file(replay, saved);
    const auto passkeys_path = fixture.snapshot / "passkeys.json";
    const auto passkeys = read_file(passkeys_path);
    auto invalid_passkeys = Json::parse(passkeys);
    invalid_passkeys["credentials"][0]["transports"] = Json::array({"internal", "internal"});
    write_private_file(passkeys_path, invalid_passkeys.dump() + '\n');
    const auto invalid_pair = fixture.pair / "invalid-passkeys.json";
    rejects([&] { record_offline_pair(invalid_pair, fixture.dump, fixture.snapshot, recovery_sha, 11); },
            "Invalid private passkey catalog");
    require(!fs::exists(invalid_pair), "Recovery recorded a catalog the gateway cannot load");
    write_private_file(passkeys_path, passkeys);
    rejects([&] {
        (void)pair.preflight(migrations, sql, state, [&] {
            write_private_file(fixture.dump, contents + "-- changed after SQL validation\n");
        });
    }, "integrity");
    write_private_file(fixture.dump, contents);
    const auto folder = open_private_directory(root);
    fs::create_symlink(fixture.dump, root / "linked.sql");
    rejects([&] { (void)read_private(folder.get(), "linked.sql", 1048576); });
    require(::mkfifo((root / "waiting.sql").c_str(), 0600) == 0, "Cannot create isolated FIFO");
    rejects([&] { (void)read_private(folder.get(), "waiting.sql", 1048576); });
    fs::permissions(fixture.dump, fs::perms::owner_read | fs::perms::owner_write | fs::perms::group_read);
    rejects([&] { (void)pair.preflight(migrations, sql, state); }, "Unsafe private source");
    fs::permissions(fixture.dump, fs::perms::owner_read | fs::perms::owner_write);
    require(!fs::exists(sql) && !fs::exists(state), "Failed preflight wrote a target");
}

void check_history(const OfflineRecoveryFixture& fixture, const fs::path& migrations) {
    const auto contents = read_file(fixture.dump);
    const auto& [name, hash] = fixture.identities.at(11);
    struct BadExport { std::string content; std::string_view diagnostic; };
    const std::array invalid{
        BadExport{"CREATE TABLE `fixture` (id INT);\n", "Incomplete matched schema"},
        BadExport{replace_first(contents, "(11,'hub_service_audit'", "(12,'hub_service_audit'"), "migration identity"},
        BadExport{replace_first(contents, "'applied')", "'applying')"), "Malformed migration export"},
        BadExport{replace_first(contents, name, "unrelated_catalog"), "migration identity"},
        BadExport{replace_first(contents, hash, std::string(64, 'f')), "migration identity"},
        BadExport{replace_first(contents, "),(2,", "),SELECT 1,(2,"), "Malformed migration export"},
        BadExport{replace_first(contents, " VALUES (", " VALUES\n(").substr(0, contents.size() - 2), "Incomplete or oversized"},
        BadExport{"INSERT INTO `dc24h_schema_migrations` VALUES " + std::string(1048577, 'X') + '\n',
                  "Oversized migration export line"},
    };
    const auto sql = fixture.root / "new-sql", state = fixture.root / "new-gateway";
    std::size_t case_index = 0;
    for (const auto& bad : invalid) {
        const auto pair_file = fixture.pair / ("case-" + std::to_string(case_index++) + ".json");
        write_private_file(fixture.dump, bad.content);
        record_offline_pair(pair_file, fixture.dump, fixture.snapshot, recovery_sha, 11);
        const RecoveryPair fresh(pair_file, fixture.dump, fixture.snapshot, recovery_sha);
        rejects([&] { (void)fresh.preflight(migrations, sql, state); }, bad.diagnostic);
    }
    auto fractional = replace_first(contents, "VALUES (", "VALUES  ( ");
    fractional = replace_first(fractional, "),(2,", "), (2,");
    fractional = replace_first(fractional, "'2026-11-24 00:00:00'", "'2026-11-24 00:00:00.123456'");
    auto multiline = replace_first(contents, " VALUES (", " VALUES\n(");
    multiline = replace_first(multiline, "),(2,", "),\n(2,");
    for (const auto& [name_part, data] : std::array{std::pair{"fractional", fractional}, std::pair{"multiline", multiline}}) {
        const auto pair_file = fixture.pair / (std::string(name_part) + ".json");
        write_private_file(fixture.dump, data);
        record_offline_pair(pair_file, fixture.dump, fixture.snapshot, recovery_sha, 11);
        require(RecoveryPair(pair_file, fixture.dump, fixture.snapshot, recovery_sha)
                    .preflight(migrations, sql, state).at("sql_export_applied_migration_rows") == 11,
                "A valid MariaDB v11 export was refused");
    }
    for (int version = min_recovery_migration_version; version <= max_recovery_migration_version; ++version) {
        require(sql_migration_rows(fixture_dump(fixture.identities, version), fixture.identities) == version,
                "A historical or current migration prefix was refused");
    }
    const auto& latest = fixture.identities.at(max_recovery_migration_version).second;
    const auto latest_dump = fixture_dump(fixture.identities, max_recovery_migration_version);
    const auto latest_pair = fixture.pair / "current.json";
    write_private_file(fixture.dump, latest_dump);
    record_offline_pair(latest_pair, fixture.dump, fixture.snapshot, recovery_sha, max_recovery_migration_version);
    require(RecoveryPair(latest_pair, fixture.dump, fixture.snapshot, recovery_sha)
                .preflight(migrations, sql, state).at("sql_export_applied_migration_rows") == max_recovery_migration_version,
            "The current migration export was refused");
    rejects([&] {
        (void)sql_migration_rows(replace_first(latest_dump, latest, std::string(64, '0')), fixture.identities);
    }, "migration identity");
    require(redacted_row_shape("(1,'PersonallyIdentifyingAccountName','abc',NULL,'applied');") == "fields5_nqqzq" &&
            redacted_row_shape("garbagePersonallyIdentifyingAccountName") == "missing_tuple",
            "Migration diagnostic exposed private field values");
    require(!fs::exists(sql) && !fs::exists(state), "Migration scan wrote a target");
    write_private_file(fixture.dump, contents);
}

void check_legacy_archive(const OfflineRecoveryFixture& fixture, const fs::path& cli) {
    const auto archive = fixture.root / "archive";
    const auto pair_directory = fixture.root / "archive-pair";
    private_directory(pair_directory);
    snapshot_private_state(fixture.snapshot, archive);
    const auto dump = fixture.root / "archive.sql";
    write_private_file(dump, "INSERT INTO unrelated VALUES ('" + std::string(2 * 1024 * 1024, 'x') + "');\n" +
                       fixture_dump(fixture.identities, 14));
    create_recovery_pair(dump, archive, pair_directory, recovery_sha);
    const auto sql = fixture.root / "archive-sql-target";
    const auto state = fixture.root / "archive-state-target";
    const std::vector<std::string> args{cli.string(), "--mariadb-dump", dump.string(),
        "--private-snapshot", archive.string(), "--pair-directory", pair_directory.string(), "--commit-sha", recovery_sha,
        "--fresh-sql-destination", sql.string(), "--fresh-private-destination", state.string(), "--ack-isolated"};
    const auto result = Json::parse(checked(args, 10s));
    require(result.at("sql_export_applied_migration_rows") == 14 && result.at("verified_components") == 6 &&
            result.at("restore_performed") == false && !fs::exists(sql) && !fs::exists(state),
            "Existing archive preflight lost migration evidence or wrote a destination");
    write_private_file(dump, fixture_dump(fixture.identities, 12));
    require(command(args, 10s).status != 0, "Existing archive preflight accepted a different SQL generation");
}
} // namespace

int main(int argc, char** argv) {
    return test_main([&] {
        require(argc == 3, "Expected migration catalog and native preflight executable");
        const TestDirectory root("dc24h-recovery-preflight");
        const fs::path migrations(argv[1]);
        const OfflineRecoveryFixture fixture(root.path, migrations);
        check_paths(fixture, migrations);
        check_integrity(fixture, migrations);
        check_history(fixture, migrations);
        check_legacy_archive(fixture, argv[2]);

        const std::vector<std::string> args{argv[2], "--migrations", migrations.string(),
            "--mariadb-dump", fixture.dump.string(), "--private-snapshot", fixture.snapshot.string(),
            "--pair-directory", fixture.pair.string(), "--commit-sha", std::string(40, 'b'),
            "--fresh-sql-destination", (root.path / "new-sql").string(),
            "--fresh-private-destination", (root.path / "new-gateway").string(), "--ack-isolated"};
        const auto log = root.path / "cli.log";
        Child process(args, log);
        require(process.wait(5s, "Preflight refusal") == 1, "The native CLI accepted a wrong SHA");
        const auto diagnostic = read_file(log);
        require(diagnostic.find("refused") != diagnostic.npos && diagnostic.find(root.path.string()) == diagnostic.npos &&
                diagnostic.find("CREATE TABLE") == diagnostic.npos, "The preflight CLI leaked private evidence");
    });
}
