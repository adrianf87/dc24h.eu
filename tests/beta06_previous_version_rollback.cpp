#include "beta_recovery_support.hpp"
#include "beta_private_files.hpp"
#include "beta06_auth_gate.hpp"

#include <csignal>

using namespace beta_test;

int main(int argc, char** argv) {
    ::signal(SIGPIPE, SIG_IGN);
    return test_main([&] {
        require(argc == 5, "Usage: beta06_previous_version_rollback ROOT CURRENT PREVIOUS PREVIOUS_CHECKOUT");
        const auto image = disposable_fixture_image();
        const auto sha = environment("SOURCE_SHA");
        require(beta06::valid_source_sha(sha), "Exact source SHA required");
        const auto root = fs::canonical(argv[1]);
        const auto current = fs::canonical(argv[2]);
        const auto historical = fs::canonical(argv[3]);
        verify_checkout(fs::canonical(argv[4]));
        require(program_version(historical) == previous_version && program_version(current) == current_version(),
                "Historical and current runtime versions must match their pinned identities");

        const TestDirectory base("dc24h-prior-version");
        const auto tools = recovery_database_tools();
        MariaDb source(tools);
        const auto config = database_config(source);
        migrate(historical, config);
        seed_rollback_account(source, "ci-prior-version");
        const auto gateway = base.path / "gateway";
        make_gateway_fixture(gateway);
        const auto work = base.path / "offline";
        private_directory(work);
        const RecoveryPair pair(work, source, gateway, root / "database/migrations", sha, 11);
        migrate(current, config);
        verify_database_status(current, config, latest_migration_version(root / "database/migrations"));
        source.stop();

        const auto rejected = base.path / "candidate";
        fs::copy_file(current, rejected);
        write_private_file(rejected, "corrupted isolated candidate");
        const auto expected = file_sha256(historical);
        require(file_sha256(rejected) != expected, "Corrupt candidate matched historical executable fingerprint");
        const auto rollback = base.path / "prior-hub";
        fs::copy_file(historical, rollback);
        require(file_sha256(rollback) == expected && program_version(rollback) == previous_version,
                "Rolled back package differs from historical executable");
        MariaDb restored(tools);
        const auto restored_config = database_config(restored);
        const auto private_files = work / "restored";
        pair.restore(restored, private_files);
        verify_rollback(restored, private_files, pair, rollback, restored_config);
        restored.stop();
        restored.start();
        verify_rollback(restored, private_files, pair, rollback, restored_config);
        restored.stop();

        report_if_requested("beta06-previous-version-rollback.json", {{"schema", 1}, {"source_sha", sha},
            {"prior_source_sha", previous_sha}, {"os_image", image},
            {"current_version", current_version().substr(std::string_view("dc24h.eu ").size())}, {"previous_version", std::string(previous_version).substr(std::string_view("dc24h.eu ").size())},
            {"historical_binary_distinct", true}, {"prior_package_byte_exact", true},
            {"fresh_mariadb_v11_and_five_private_files_restored", true},
            {"previous_binary_database_status_accepted", true}, {"fresh_database_service_restarted", true},
            {"package_manager_rollback_exercised", false}, {"production_rollback_claim", false},
            {"real_browser_reauthentication_exercised", false}});
    });
}
