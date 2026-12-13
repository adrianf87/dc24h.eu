#include "beta_recovery_support.hpp"
#include "beta_private_files.hpp"
#include "beta07_ci_deb.hpp"
#include "api_support.hpp"

#include <csignal>
#include <pwd.h>
#include <thread>
#include <unistd.h>

namespace {
using namespace beta_test;

std::string status(const deb::Layout& layout, const std::string& field = "${Status}") {
    return checked({"dpkg-query", "-W", "-f=" + field, layout.name});
}

void dpkg_install(const fs::path& package) {
    checked({"sudo", "-n", "dpkg", "--install", package.string()}, 50s);
}

void dpkg_refuses(const fs::path& package) {
    require(command({"sudo", "-n", "dpkg", "--install", package.string()}, 50s).status != 0,
            "Injected dpkg failure unexpectedly succeeded");
}

class PackageCleanup {
public:
    explicit PackageCleanup(std::string name) : name_(std::move(name)) {}
    ~PackageCleanup() {
        if (armed_) {
            try {
                purge();
            } catch (const std::exception&) {
                std::cerr << "Disposable dpkg fixture cleanup failed\n";
            }
        }
    }

    void purge() {
        checked({"sudo", "-n", "dpkg", "--purge", name_}, 50s);
        armed_ = false;
    }

private:
    std::string name_;
    bool armed_ = true;
};

void rehearse_systemd(const fs::path& installed, const fs::path& config, const fs::path& directory) {
    require(installed == fs::path("/") / deb::layout().admin, "Installed CI maintenance authority required");
    const auto api = enable_api(config, directory);
    const auto unit = "dc24h-beta09-cpp-" + std::to_string(::getpid()) + ".service";
    const auto* user = ::getpwuid(::geteuid());
    require(user, "Cannot identify fixture service user");
    const std::string runner = user->pw_name;
    const auto systemctl = [&](const std::string& verb) {
        checked({"sudo", "-n", "systemctl", verb, unit}, 25s);
    };
    const auto active = [&] {
        return command({"systemctl", "is-active", "--quiet", unit}, 25s).status == 0;
    };
    try {
        checked({"sudo", "-n", "systemd-run", "--collect", "--unit=" + unit, "--property=Type=exec",
                 "--property=User=" + runner, "--property=PrivateNetwork=yes", "--property=NoNewPrivileges=yes",
                 "--property=ProtectSystem=strict", "--property=ProtectHome=yes", "--property=ProtectKernelTunables=yes",
                 "--property=ProtectControlGroups=yes", "--property=CapabilityBoundingSet=",
                 "--property=RestrictAddressFamilies=AF_UNIX", "--property=ReadWritePaths=" + directory.string(),
                 installed.string(), "--config", config.string()}, 25s);
        for (const int cycle : {0, 1}) {
            const auto deadline = std::chrono::steady_clock::now() + 20s;
            for (;;) {
                require(std::chrono::steady_clock::now() < deadline && active(),
                        "Old C++ systemd maintenance service did not reach readiness");
                try {
                    require(fetch_status(api.endpoint, api.token).at("server").at("core_running") == false,
                            "Old C++ maintenance unexpectedly started the hub");
                    break;
                } catch (const std::system_error&) {
                    std::this_thread::sleep_for(100ms);
                }
            }
            const std::map<std::string, std::string> protections{{"User", runner}, {"PrivateNetwork", "yes"},
                {"NoNewPrivileges", "yes"}, {"ProtectSystem", "strict"}, {"ProtectHome", "yes"},
                {"ProtectKernelTunables", "yes"}, {"ProtectControlGroups", "yes"},
                {"RestrictAddressFamilies", "AF_UNIX"}};
            for (const auto& [property, value] : protections) {
                require(trim(checked({"systemctl", "show", "--property=" + property, "--value", unit}, 25s)) == value,
                        "Ineffective systemd sandbox property " + property);
            }
            if (cycle == 0) {
                systemctl("restart");
            }
        }
        systemctl("stop");
        require(!active(), "Transient C++ service remained active after stop");
    } catch (...) {
        (void)command({"sudo", "-n", "systemctl", "stop", unit}, 25s);
        (void)command({"sudo", "-n", "systemctl", "reset-failed", unit}, 25s);
        throw;
    }
}

void run_dpkg(const fs::path& root, const fs::path& current, const fs::path& historical, const fs::path& checkout,
              const fs::path& current_admin, const fs::path& previous_admin, const fs::path& seeder) {
    const auto image = hosted_image(true);
    require(!tool("sudo").empty(), "Hosted package fixture requires sudo");
    const auto sha = environment("SOURCE_SHA");
    require(hex_string(sha, 40), "Exact source SHA required");
    verify_checkout(checkout);
    require(program_version(historical) == previous_version && program_version(current) == current_version(),
            "Current or previous executable version mismatch");
    const bool test_auth = !previous_admin.empty();
    require(test_auth == (!current_admin.empty() && !seeder.empty()), "Supply both maintenance binaries and seeder");
    const auto paths = deb::layout();
    require(command({"dpkg-query", "-W", "-f=${Status}", paths.name}).status != 0,
            "CI-only package name is already present");
    require(!fs::exists(fs::symlink_status(deb::unit_guard)), "Inert fixture service guard must remain absent");

    const TestDirectory base("dc24h-hosted-dpkg");
    const auto old_deb = deb::build(historical, base.path / "old-stage", deb::prior_version,
                                    previous_sha, previous_admin);
    const auto new_deb = deb::build(current, base.path / "new-stage", deb::current_version, sha, current_admin);
    const auto preinst_deb = deb::build(current, base.path / "preinst-stage", deb::preinst_version,
                                        sha, current_admin, true);
    const auto postinst_deb = deb::build(current, base.path / "postinst-stage", deb::postinst_version,
                                         sha, current_admin, false, true);
    const auto tools = recovery_database_tools();
    MariaDb source(tools);
    const auto config = database_config(source);
    migrate(historical, config);
    seed_rollback_account(source, "ci-dpkg");
    source.sql("INSERT INTO dc24h.dc24h_accounts (id,name,role,status,created_at,updated_at,revision) "
               "VALUES (8,'ci-disabled','administrator','disabled',1,2,3)");
    const auto gateway = base.path / "gateway";
    make_gateway_fixture(gateway);
    const auto work = base.path / "offline";
    private_directory(work);
    RecoveryPair pair(work, source, gateway, root / "database/migrations", sha, 11);
    const auto trust = base.path / "trust";
    pair.authenticate(trust);
    migrate(current, config);
    verify_database_status(current, config, 13);
    source.stop();

    const auto installed = fs::path("/") / paths.binary;
    const auto installed_admin = fs::path("/") / paths.admin;
    const auto expected_new_hash = file_sha256(current);
    constexpr std::string_view configured = "install ok installed";
    const std::string status_and_version = "${Status}|${Version}";
    PackageCleanup cleanup(paths.name);
    dpkg_install(old_deb);
    require(program_version(installed) == previous_version, "Previous installed executable version mismatch");
    dpkg_install(new_deb);
    require(program_version(installed) == current_version() && file_sha256(installed) == expected_new_hash &&
            status(paths) == configured, "Current executable not installed byte-exact");
    if (test_auth) {
        require(file_sha256(installed_admin) == file_sha256(current_admin),
                "Current maintenance executable hash mismatch");
    }
    const auto corrupt = base.path / "corrupt.deb";
    write_private_file(corrupt, "invalid test-only dpkg archive\n");
    dpkg_refuses(corrupt);
    require(file_sha256(installed) == expected_new_hash, "Corrupt archive changed the installed executable");
    dpkg_refuses(preinst_deb);
    require(file_sha256(installed) == expected_new_hash &&
            status(paths, status_and_version) == std::string(configured) + '|' + deb::current_version,
            "Pre-unpack failure altered installed state");
    dpkg_refuses(postinst_deb);
    const auto failed_state = status(paths, status_and_version);
    const auto failed_version = "|" + std::string(deb::postinst_version);
    require(failed_state.ends_with(failed_version) && failed_state != std::string(configured) + failed_version,
            "Post-unpack failure did not leave the expected unconfigured version");
    require(command({"systemctl", "is-active", "--quiet", paths.unit}).status != 0,
            "Inert CI service unexpectedly activated");

    dpkg_install(old_deb);
    require(file_sha256(installed) == file_sha256(historical) && program_version(installed) == previous_version &&
            status(paths, status_and_version) == std::string(configured) + '|' + deb::prior_version,
            "Previous executable or dpkg state was not restored");
    if (test_auth) {
        require(file_sha256(installed_admin) == file_sha256(previous_admin) &&
                program_version(installed_admin) == "dc24h-account-admin beta-0.5.16",
                "Installed historical maintenance executable mismatch");
    }
    const auto ownership = "\n" + checked({"dpkg-query", "-L", paths.name});
    for (const auto& file : {paths.binary, paths.service, paths.provenance, paths.admin}) {
        if (file != paths.admin || test_auth) {
            require(ownership.find("\n/" + file.string() + '\n') != ownership.npos,
                    "Installed package missing a fixture ownership entry");
        }
    }

    pair.accept(trust, true);
    MariaDb recovered(tools);
    const auto restored_config = database_config(recovered);
    const auto restored = work / "restored";
    pair.restore(recovered, restored);
    verify_rollback(recovered, restored, pair, installed, restored_config);
    recovered.stop();
    recovered.start();
    verify_rollback(recovered, restored, pair, installed, restored_config);
    require(recovered.sql("SELECT status FROM dc24h.dc24h_accounts WHERE id=8") == "disabled",
            "Previously revoked account was not disabled after restart");
    if (test_auth) {
        rehearse_systemd(installed_admin, restored_config, recovered.directory.path);
    }
    checked({"node", "--import", "tsx", "tests/beta08-postrollback-state.ts", restored.string()},
            50s, root / "webadmin");
    rejects([&] { pair.accept(trust, false); }, "already accepted");
    recovered.stop();

    if (test_auth) {
        // Use the seeder compiled from the v11 checkout with the v11 binary
        // installed by dpkg. The current seeder is only an input contract.
        const auto old_seeder = historical.parent_path() / "account_webadmin_tests";
        if (!fs::is_regular_file(old_seeder)) {
            checked({"cmake", "--build", historical.parent_path().string(), "--target", "account_webadmin_tests"}, 180s);
        }
        require(fs::is_regular_file(seeder) && fs::is_regular_file(old_seeder), "Pinned historical seeder unavailable");
        run_authenticated_process(root, historical, old_seeder, installed_admin, checkout, false);
    }
    cleanup.purge();
    report_if_requested("beta07-dpkg-rollback.json", {{"schema", 1}, {"source_sha", sha},
        {"previous_sha", previous_sha}, {"os_image", image}, {"package", paths.name},
        {"previous_package", deb::prior_version}, {"candidate_package", deb::current_version},
        {"actual_dpkg_installed_upgrade_downgrade", true},
        {"failed_upgrade_refused_without_binary_replacement", true},
        {"valid_preinst_failure_kept_previous_installed_state", true},
        {"valid_postinst_failure_required_explicit_previous_package_recovery", true},
        {"inert_ci_service_remained_inactive", true}, {"installed_binary_and_unit_owned", true},
        {"previous_executable_hash_and_version_matched", true},
        {"fresh_sql_and_five_store_preflight_succeeded", true}, {"schema_v11_and_private_five_file_restore_verified", true},
        {"independently_pinned_offline_hmac_and_anti_reuse_gate", true},
        {"reopened_node_totp_revocation_audit_and_budget_state", true},
        {"revoked_account_stays_disabled_after_previous_binary_restart", true},
        {"restart_of_fresh_database_accepted", true}, {"historical_maintenance_binary_installed_and_hashed", test_auth},
        {"historical_maintenance_actual_password_totp_and_browser_passkey", test_auth},
        {"historical_maintenance_pinned_status_adapter_ci_only", test_auth},
        {"historical_maintenance_independent_matched_v11_five_store_recovery", test_auth},
        {"actual_systemd_old_cpp_maintenance_start_restart_stop", test_auth},
        {"production_package_or_rollback_claim", false}});
    std::cout << "Disposable hosted Ubuntu dpkg upgrade/downgrade and matched v11 rollback passed\n";
}
} // namespace

int main(int argc, char** argv) {
    ::signal(SIGPIPE, SIG_IGN);
    return test_main([&] {
        require(argc == 5 || argc == 8,
                "Usage: beta07_dpkg_process_tests ROOT CURRENT PREVIOUS PREVIOUS_CHECKOUT [CURRENT_ADMIN PREVIOUS_ADMIN SEEDER]");
        const bool full = argc == 8;
        run_dpkg(fs::canonical(argv[1]), fs::canonical(argv[2]), fs::canonical(argv[3]), fs::canonical(argv[4]),
                 full ? fs::canonical(argv[5]) : fs::path{}, full ? fs::canonical(argv[6]) : fs::path{},
                 full ? fs::canonical(argv[7]) : fs::path{});
    });
}
