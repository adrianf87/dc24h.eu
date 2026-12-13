#pragma once

#include "beta_private_files.hpp"
#include "beta_recovery_support.hpp"

namespace beta_test {
inline const std::string recovery_sha(40, 'a');

inline std::string migration_row(int version, const MigrationIdentities& identities) {
    const auto& [name, hash] = identities.at(version);
    return '(' + std::to_string(version) + ",'" + name + "','" + hash + "','2026-11-24 00:00:00','applied')";
}

inline std::string fixture_dump(const MigrationIdentities& identities, int limit = 11) {
    std::string text = "CREATE TABLE `dc24h_schema_migrations` (\n"
                       "  `version` int unsigned NOT NULL\n);\n"
                       "INSERT INTO `dc24h_schema_migrations` VALUES ";
    for (int version = 1; version <= limit; ++version) {
        if (version != 1) {
            text += ',';
        }
        text += migration_row(version, identities);
    }
    return text + ";\n";
}

struct OfflineRecoveryFixture {
    OfflineRecoveryFixture(const fs::path& directory, const fs::path& migrations)
        : root(directory), dump(root / "state.sql"), snapshot(root / "snapshot"),
          pair(root / "pair"), manifest(pair / "recovery-pair.json"), identities(migration_identities(migrations)) {
        make_gateway_fixture(snapshot);
        private_directory(pair);
        write_private_file(dump, fixture_dump(identities));
        record_offline_pair(manifest, dump, snapshot, recovery_sha, 11);
    }

    RecoveryPair load() const { return RecoveryPair(manifest, dump, snapshot, recovery_sha); }

    const fs::path root;
    const fs::path dump;
    const fs::path snapshot;
    const fs::path pair;
    const fs::path manifest;
    const MigrationIdentities identities;
};
} // namespace beta_test
