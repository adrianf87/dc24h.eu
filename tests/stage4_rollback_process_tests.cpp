#include "stage4_recovery_process.hpp"
#include "stage4_performance.hpp"

#include <algorithm>
#include <csignal>
#include <future>

using namespace beta_test;

int main(int argc, char** argv) {
    const bool guest = environment("DC24H_DEBIAN_STAGE4") == "1";
    const bool hosted = environment("GITHUB_ACTIONS") == "true" || guest;
    const bool local = argc == 4 && std::string_view(argv[3]) == "--local-rehearsal";
    if (!hosted && !local && argc == 3) {
        std::cout << "Stage IV recovery measurements run only on hosted Ubuntu CI\n";
        return 77;
    }
    std::signal(SIGPIPE, SIG_IGN);
    return test_main([&] {
        require(argc == 3 || (!hosted && local), "Pass the built hub and the SQL migration directory");
        const auto binary = fs::canonical(argv[1]);
        const auto migrations = fs::canonical(argv[2]);
        const auto recovery_schema = latest_migration_version(migrations);
        std::string sha(40, '0');
        if (hosted) {
            (void)disposable_fixture_image();
            sha = required_source_sha(environment("SOURCE_SHA"));
        }

        TestDirectory work("dc24h-stage4-rollback");
        const auto tools = recovery_database_tools();
        MariaDb source(tools);
        const auto config = database_config(source);
        migrate(binary, config);
        seed_rollback_account(source, "ci-rollback");
        const auto gateway = work.path / "gateway";
        const auto checkpoint = work.path / "checkpoint";
        make_gateway_fixture(gateway);
        private_directory(checkpoint);
        const RecoveryPair pair(checkpoint, source, gateway, migrations, sha, recovery_schema);

        const auto package = work.path / "installed-hub";
        const auto package_backup = work.path / "package-backup";
        const auto config_backup = work.path / "config-backup";
        fs::copy_file(binary, package);
        fs::copy_file(package, package_backup);
        fs::copy_file(config, config_backup);
        const auto binary_hash = file_sha256(package);
        const auto config_hash = file_sha256(config);

        constexpr int workers = 4;
        constexpr int requests = 40;
        const auto query_start = std::chrono::steady_clock::now();
        std::vector<std::future<double>> queries;
        for (int worker = 0; worker < workers; ++worker) {
            queries.push_back(std::async(std::launch::async, [&] {
                double longest = 0;
                for (int request = 0; request < requests / workers; ++request) {
                    const auto started = std::chrono::steady_clock::now();
                    require(trim(checked({tools.client, "--no-defaults", "--skip-ssl", "--protocol=socket",
                        "--socket=" + source.socket.string(), "--user=root", "--batch", "--skip-column-names",
                        "--execute=SELECT role FROM dc24h.dc24h_accounts WHERE id=7"}, 4s)) == "owner",
                        "Concurrent fixture SQL query returned an unexpected role");
                    longest = std::max(longest, 1000 * elapsed_since(started));
                }
                return longest;
            }));
        }
        double p99 = 0;
        for (auto& query : queries) {
            // With 40 samples, the nearest-rank p99 is the slowest sample.
            p99 = std::max(p99, query.get());
        }
        const auto query_seconds = elapsed_since(query_start);
        require(query_seconds < 15, "Isolated SQL workload exceeded the CI budget");

        const auto outage = std::chrono::steady_clock::now();
        source.stop();
        require(command({binary.string(), "--config", config.string(), "--database-status"}, 5s).status != 0,
                "The hub reported a healthy database after the socket outage");
        write_private_file(package, "deliberately-invalid-test-package");
        write_private_file(config, "[database]\nenabled=on\ninvalid=fixture\n");
        require(file_sha256(package) != binary_hash && file_sha256(config) != config_hash,
                "Isolated fixture corruption was not observed");
        require(command({binary.string(), "--config", config.string(), "--check-config"}, 5s).status != 0,
                "The hub accepted a damaged configuration");
        fs::copy_file(package_backup, package, fs::copy_options::overwrite_existing);
        fs::copy_file(config_backup, config, fs::copy_options::overwrite_existing);
        fs::permissions(package, fs::status(package_backup).permissions());
        require(file_sha256(package) == binary_hash && file_sha256(config) == config_hash &&
                program_version(package) == program_version(binary), "The recovered package or config differs from its backup");

        MariaDb restored(tools, MariaDb::Initialization::deferred);
        const auto state = work.path / "restored-state";
        const auto restored_config = restore_stage4(pair, migrations, restored, state, package, recovery_schema);
        const auto rto = elapsed_since(outage);
        require(rto < recovery_limit_seconds, "Isolated rollback exceeded the CI budget");
        restored.stop();
        restored.start();
        verify_recovered_stage4(restored, state, pair, package, restored_config, recovery_schema);
        restored.stop();

        if (hosted) {
            report_if_requested("stage4-failure-rollback.json", {{"schema", 1},
                {"evidence", guest ? "disposable-debian-kvm-package-config-db-state" : "disposable-hosted-ubuntu-package-config-db-state"}, {"source_sha", sha},
                {"os", os_release_value("PRETTY_NAME")}, {"service_socket_outage_observed", true},
                {"corrupted_package_and_config_rejected", true}, {"package_and_config_restored_byte_exact", true},
                {"mariadb_schema", recovery_schema},
                // Compatibility field consumed by the earlier evidence gate.
                {"fresh_mariadb_v11_and_five_private_files_restored", true}, {"grants_replay_audit_passkeys_revalidated", true},
                {"recovered_database_service_restarted", true}, {"synthetic_rpo_lost_acknowledged_writes", 0},
                {"synthetic_rto_seconds", three_decimals(rto)}, {"mariadb_query_requests", requests}, {"mariadb_query_errors", 0},
                {"mariadb_query_p99_ms_including_client_startup", three_decimals(p99)},
                {"mariadb_query_successful_rps", three_decimals(requests / query_seconds)}, {"capacity_claim", false},
                {"production_rpo_rto_claim", false}, {"package_manager_downgrade_exercised", false},
                {"gateway_browser_session_reauthentication_exercised", false}});
        }
        std::cout << "Restored the isolated package, config, database and private state\n";
    });
}
