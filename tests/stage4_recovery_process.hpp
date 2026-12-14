#pragma once

#include "beta_recovery_support.hpp"
#include "beta_private_files.hpp"
#include "stage4_private_recovery.hpp"

#include <cmath>

namespace beta_test {
inline constexpr int recovery_schema = 13;
inline constexpr double recovery_limit_seconds = 120;

inline double elapsed_since(std::chrono::steady_clock::time_point start) {
    return std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
}

inline double three_decimals(double value) { return std::round(value * 1000) / 1000; }

inline void verify_recovered_stage4(const MariaDb& database, const fs::path& directory, const RecoveryPair& pair,
                                    const fs::path& binary, const fs::path& config) {
    verify_rollback(database, directory, pair, binary, config, recovery_schema);
    const auto files = open_private_directory(directory);
    require(validate_private_audit(read_private(files.get(), "audit.jsonl", 8 * 1024 * 1024)) == 1,
            "Recovered audit chain differs from the fixture");
    const auto replay = read_private(files.get(), "replay.jsonl", 1024 * 1024);
    require(replay == Json({{"actor", "7"}, {"step", 1234}}).dump() + '\n',
            "Recovered replay history differs from the fixture");
    const auto limiter = Json::parse(read_private(files.get(), "rate-limits.json", 65536));
    require(limiter_buckets(limiter).size() == 1 && limiter.at("buckets").at(0).at("count") == 3,
            "Recovered rate-limit history differs from the fixture");
}

inline fs::path restore_stage4(const RecoveryPair& pair, const fs::path& migrations, MariaDb& recovery,
                               const fs::path& destination, const fs::path& binary) {
    const auto preflight = pair.preflight(migrations, recovery.directory.path / "data", destination);
    require(preflight.at("verified_components") == 6 &&
            preflight.at("sql_export_applied_migration_rows") == recovery_schema,
            "Matched SQL/private-state preflight failed");
    recovery.initialize();
    const auto config = database_config(recovery);
    pair.restore(recovery, destination);
    verify_recovered_stage4(recovery, destination, pair, binary, config);
    return config;
}
} // namespace beta_test
