#include "beta_recovery_support.hpp"
#include "beta_private_files.hpp"
#include "stage4_private_recovery.hpp"

using namespace beta_test;

int main(int argc, char** argv) {
    try {
        std::map<std::string_view, std::string> options;
        bool isolated = false;
        for (int i = 1; i < argc; ++i) {
            const std::string_view option(argv[i]);
            if (option == "--ack-isolated") {
                require(!isolated, "Duplicate acknowledgement");
                isolated = true;
            } else {
                require(i + 1 < argc && options.emplace(option, argv[++i]).second, "Invalid recovery option");
            }
        }
        require(isolated && options.size() == (options.contains("--migrations") ? 7 : 6),
                "Expected isolated native recovery fixture paths");
        const fs::path pair_directory = options.at("--pair-directory");
        const auto manifest = pair_directory / recovery_pair_manifest;
        const fs::path dump = options.at("--mariadb-dump");
        const fs::path snapshot = options.at("--private-snapshot");
        const fs::path sql = options.at("--fresh-sql-destination");
        const fs::path state = options.at("--fresh-private-destination");
        const auto& sha = options.at("--commit-sha");
        const fs::path migrations = options.contains("--migrations") ? options.at("--migrations") : DC24H_RECOVERY_MIGRATIONS;
        const auto directory = open_private_directory(pair_directory);
        const auto schema = Json::parse(read_private(directory.get(), manifest.filename(), 4096));
        Json report;
        if (schema.contains("private_manifest")) {
            check_recovery_destinations({dump, snapshot, pair_directory}, sql, state);
            const auto identities = migration_identities(migrations);
            int rows = 0;
            const auto pair = verify_recovery_pair(dump, snapshot, manifest, sha, [&](int fd) {
                rows = sql_migration_rows(fd, identities);
            });
            report = {{"schema", 1}, {"source_sha", sha}, {"verified_components", pair.at("verified_files")},
                      {"pair_sha256", pair.at("pair_hash")}, {"fresh_targets_checked", 2},
                      {"sql_export_applied_migration_rows", rows}, {"sql_export_shape_checked", true},
                      {"sql_export_migration_identity_checked", true}, {"schema_v11_verified_after_import", false},
                      {"writers_quiescent_verified", false}, {"restore_performed", false}, {"destructive_changes", false}};
        } else {
            report = RecoveryPair(manifest, dump, snapshot, sha).preflight(migrations, sql, state);
        }
        std::cout << report.dump() << '\n';
        return 0;
    } catch (const std::exception&) {
        std::cerr << "Recovery preflight refused; verify isolated offline evidence privately.\n";
        return 1;
    }
}
