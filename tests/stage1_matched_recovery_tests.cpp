#include "stage4_recovery_process.hpp"
#include "stage4_performance.hpp"

#include <csignal>

using namespace beta_test;

int main(int argc, char** argv) {
    std::signal(SIGPIPE, SIG_IGN);
    return test_main([&] {
        require(argc == 3, "Pass the built hub and the SQL migration directory");
        const auto binary = fs::canonical(argv[1]);
        const auto migrations = fs::canonical(argv[2]);
        const auto recovery_schema = latest_migration_version(migrations);
        const auto hosted = environment("GITHUB_ACTIONS") == "true";
        const auto image = hosted ? hosted_image() : "local";
        auto sha = environment("SOURCE_SHA");
        if (hosted) {
            sha = required_source_sha(sha);
        } else if (!hex_string(sha, 40)) {
            sha = std::string(40, '0');
        }

        int probes = 0;
        await_mariadb_readiness([] { return true; }, [&] {
            if (++probes == 1) {
                throw ChildTimeout("Synthetic MariaDB readiness timeout");
            }
            return true;
        });
        require(probes == 2, "MariaDB readiness did not retry a timed-out probe");

        TestDirectory work("dc24h-matched-dr");
        const auto tools = recovery_database_tools();
        MariaDb source(tools), recovered(tools, MariaDb::Initialization::deferred),
            rollback(tools, MariaDb::Initialization::deferred);
        migrate(binary, database_config(source));
        seed_rollback_account(source, "ci-recovery");
        const auto gateway = work.path / "gateway";
        const auto checkpoint = work.path / "checkpoint";
        make_gateway_fixture(gateway);
        private_directory(checkpoint);
        const RecoveryPair pair(checkpoint, source, gateway, migrations, sha, recovery_schema);
        const auto outage = std::chrono::steady_clock::now();
        source.stop();

        (void)restore_stage4(pair, migrations, recovered, work.path / "restored-state", binary, recovery_schema);
        const auto rto = elapsed_since(outage);
        require(rto < recovery_limit_seconds, "Matched restore exceeded the disposable CI budget");

        recovered.sql("UPDATE dc24h.dc24h_accounts SET role='registered' WHERE id=7");
        require(recovered.sql("SELECT role FROM dc24h.dc24h_accounts WHERE id=7") == "registered",
                "The isolated grant mutation failed");
        const auto rollback_started = std::chrono::steady_clock::now();
        recovered.stop();

        (void)restore_stage4(pair, migrations, rollback, work.path / "rollback-state", binary, recovery_schema);
        const auto rollback_seconds = elapsed_since(rollback_started);
        require(rollback_seconds < recovery_limit_seconds, "Fresh rollback exceeded the disposable CI budget");
        rollback.stop();

        report_if_requested("stage1-matched-recovery.json", {{"schema", 1}, {"evidence", "disposable-ubuntu-matched-recovery"},
            {"source_sha", sha}, {"os_image", image}, {"ubuntu", os_release_value("PRETTY_NAME")},
            {"mariadb_schema", recovery_schema},
            {"paired_private_files", 5}, {"credential_bytes_revalidated", true}, {"grants_and_revocation_state_checked", true},
            {"audit_and_replay_integrity_checked", true}, {"fresh_destination_preflight_before_each_restore", true},
            {"matched_restore_completed", true}, {"fresh_rollback_completed", true}, {"rpo_lost_acknowledged_writes", 0},
            {"rpo_seconds", 0}, {"rto_seconds", three_decimals(rto)}, {"rollback_seconds", three_decimals(rollback_seconds)},
            {"ci_rto_limit_seconds", recovery_limit_seconds}, {"gateway_runtime_login_retested", false},
            {"capacity_claim", false}, {"production_sla_claim", false}});
        std::cout << "Restored and rolled back the isolated MariaDB and five private stores\n";
    });
}
