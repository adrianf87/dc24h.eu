#include "beta07_ci_deb.hpp"
#include "beta_recovery_support.hpp"

#include <pwd.h>
#include <set>
#include <thread>
#include <unistd.h>

namespace {
using namespace beta_test;

bool path_present(const fs::path& path) {
    return fs::exists(fs::symlink_status(path));
}

CommandResult sudo_command(std::vector<std::string> args) {
    args.insert(args.begin(), {"sudo", "-n"});
    return command(std::move(args), 30s);
}

void sudo_checked(std::vector<std::string> args) {
    require(sudo_command(std::move(args)).status == 0, "Hosted Stage IV fixture command failed");
}

bool active(const std::string& unit) {
    return command({"systemctl", "is-active", "--quiet", unit}).status == 0;
}

void verify_installed(const deb::Layout& layout, std::string_view version, const fs::path& hub, const fs::path& admin) {
    require(trim(checked({"dpkg-query", "-W", "-f=${Status}|${Version}", layout.name})) ==
            "install ok installed|" + std::string(version), "Wrong installed fixture version");
    require(file_sha256(fs::path("/") / layout.binary) == file_sha256(hub), "Incorrect installed hub hash");
    require(file_sha256(fs::path("/") / layout.admin) == file_sha256(admin), "Incorrect installed account-admin hash");
    require(!active(layout.unit), "Inert package unit was active");
    const auto enablement = trim(command({"systemctl", "is-enabled", layout.unit}).output);
    require(enablement == "static" || enablement == "disabled" || enablement == "not-found", "Inert package unit was enabled");
    const auto owned = "\n" + checked({"dpkg-query", "-L", layout.name}) + '\n';
    for (const auto& file : {layout.binary, layout.admin}) {
        require(owned.find("\n/" + file.string() + '\n') != owned.npos, "dpkg ownership mismatch");
    }
}

class PackageCleanup {
public:
    ~PackageCleanup() {
        for (const auto& name : packages_) {
            try {
                (void)sudo_command({"dpkg", "--purge", name});
            } catch (const std::exception&) {
                std::cerr << "Disposable package cleanup failed\n";
            }
        }
    }
    void install(const deb::Layout& layout, const fs::path& archive, bool expected) {
        packages_.insert(layout.name);
        const auto result = sudo_command({"dpkg", "--install", archive.string()});
        require((result.status == 0) == expected, "Unexpected dpkg fixture installation result");
    }
    void purge(const deb::Layout& layout) {
        sudo_checked({"dpkg", "--purge", layout.name});
        packages_.erase(layout.name);
    }
private:
    std::set<std::string> packages_;
};

class UnitCleanup {
public:
    ~UnitCleanup() {
        try {
            clean();
        } catch (const std::exception&) {
            std::cerr << "Disposable unit cleanup failed\n";
        }
    }

    void publish(const fs::path& source, const fs::path& target, std::string mode, bool unit = false) {
        sudo_checked({"install", "-m", std::move(mode), source.string(), target.string()});
        paths_.push_back(target);
        if (unit) {
            units_.push_back(target.filename().string());
        }
    }

    void clean() {
        for (auto unit = units_.rbegin(); unit != units_.rend(); ++unit) {
            (void)sudo_command({"systemctl", "stop", *unit});
            (void)sudo_command({"systemctl", "reset-failed", *unit});
        }
        for (auto path = paths_.rbegin(); path != paths_.rend(); ++path) {
            sudo_checked({"rm", "--", path->string()});
        }
        paths_.clear();
        if (!units_.empty()) {
            sudo_checked({"systemctl", "daemon-reload"});
            units_.clear();
        }
    }
private:
    std::vector<std::string> units_;
    std::vector<fs::path> paths_;
};

void prove_systemd_conflict(const fs::path& directory) {
    const auto suffix = std::to_string(::getpid());
    const auto old_unit = "dc24h-stage4-old-ci-" + suffix + ".service";
    const auto new_unit = "dc24h-stage4-twilight-ci-" + suffix + ".service";
    const auto marker = fs::path("/run") / ("dc24h-stage4-ci-" + suffix + ".approved");
    const fs::path units = "/run/systemd/system";
    for (const auto& target : {units / old_unit, units / new_unit, marker}) {
        require(!path_present(target), "A disposable systemd fixture already exists");
    }
    const auto* runner = ::getpwuid(::geteuid());
    require(runner && ::geteuid() != 0, "Expected unprivileged hosted systemd test identity");
    const std::string service = "Description=CI-only isolated name transition\n"
        "[Service]\nType=exec\nExecStart=/usr/bin/sleep 120\nUser=" + std::string(runner->pw_name) +
        "\nPrivateNetwork=yes\nNoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\n";
    const auto source_old = directory / "old-ci.service";
    const auto source_new = directory / "new-ci.service";
    const auto owner_marker = directory / "owner-marker";
    write_private_file(source_old, "[Unit]\n" + service);
    write_private_file(source_new, "[Unit]\nConflicts=" + old_unit + "\nAssertPathExists=" + marker.string() + '\n' + service);
    write_private_file(owner_marker, "ci-only\n");
    UnitCleanup cleanup;
    cleanup.publish(source_old, units / old_unit, "0644", true);
    cleanup.publish(source_new, units / new_unit, "0644", true);
    sudo_checked({"systemctl", "daemon-reload"});
    require(sudo_command({"systemctl", "start", new_unit}).status != 0 && !active(new_unit),
            "New fixture started without its operator marker");
    sudo_checked({"systemctl", "start", old_unit});
    require(active(old_unit), "Synthetic old service failed to start");
    cleanup.publish(owner_marker, marker, "0600");
    sudo_checked({"systemctl", "start", new_unit});
    const auto deadline = std::chrono::steady_clock::now() + 10s;
    while (!active(new_unit) || active(old_unit)) {
        require(std::chrono::steady_clock::now() < deadline, "Conflicts failed to stop the old unit");
        std::this_thread::sleep_for(100ms);
    }
    sudo_checked({"systemctl", "stop", new_unit});
    sudo_checked({"systemctl", "start", old_unit});
    require(active(old_unit) && !active(new_unit), "Synthetic rollback did not restore only the old service");
    cleanup.clean();
}

void run(const fs::path& root, const fs::path& hub, const fs::path& historical, const fs::path& checkout,
         const fs::path& admin, const fs::path& previous_admin) {
    const auto image = disposable_fixture_image(true);
    require(::geteuid() != 0 && fs::is_directory("/run/systemd/system") && !tool("sudo").empty() &&
            !tool("systemctl").empty(), "Migration requires an unprivileged GitHub-hosted systemd runner");
    const auto sha = environment("SOURCE_SHA");
    const auto report_dir = environment("DC24H_VM_REPORT_DIR");
    require(hex_string(sha, 40) && trim(checked({"git", "-C", root.string(), "rev-parse", "HEAD"})) == sha,
            "Stage IV test requires the exact source SHA");
    require(!report_dir.empty() && fs::is_directory(report_dir), "Protected report directory required");
    verify_checkout(checkout);
    require(program_version(historical) == previous_version && program_version(hub) == current_version(),
            "Stage IV hub version mismatch");
    require(trim(checked({"dpkg", "--print-architecture"})) == "amd64", "Amd64 package fixture required");
    require(!path_present(deb::unit_guard), "Inert package-unit guard unexpectedly present");

    const auto old = deb::layout(true);
    const auto current = deb::layout();
    require(old.name != current.name, "Distinct fixture package names required");
    for (const auto& layout : {old, current}) {
        require(command({"dpkg-query", "-W", "-f=${Status}", layout.name}).status != 0 &&
                !active(layout.unit) && !path_present(fs::path("/") / layout.binary) &&
                !path_present(fs::path("/") / layout.admin) && !path_present(fs::path("/") / layout.service),
                "Existing package or fixture payload on the hosted runner");
    }
    const TestDirectory directory("dc24h-stage4-name-ci");
    const auto old_deb = deb::build(historical, directory.path / "old", deb::prior_version,
        previous_sha, previous_admin, false, false, true);
    const auto new_deb = deb::build(hub, directory.path / "new", deb::current_version, sha, admin);
    const auto failing = deb::build(hub, directory.path / "failure", deb::preinst_version, sha, admin, true);
    const auto old_hash = file_sha256(historical);
    const auto new_hash = file_sha256(hub);
    require(old_hash != new_hash, "Old and current binary identities must differ");
    PackageCleanup packages;
    const auto verify_old = [&] { verify_installed(old, deb::prior_version, historical, previous_admin); };
    const auto verify_new = [&] { verify_installed(current, deb::current_version, hub, admin); };

    packages.install(old, old_deb, true);
    verify_old();
    packages.install(current, new_deb, false);
    verify_old();
    require(!path_present(fs::path("/") / current.binary), "Denied transition unpacked new hub");
    packages.purge(old);
    packages.install(current, failing, false);
    require(!path_present(fs::path("/") / current.binary), "Failed preinst unpacked new hub");
    packages.purge(current);
    packages.install(old, old_deb, true);
    verify_old();
    packages.purge(old);
    packages.install(current, new_deb, true);
    verify_new();
    require(!path_present(fs::path("/") / old.binary), "Old executable survived explicit package migration");
    packages.install(old, old_deb, false);
    verify_new();
    packages.purge(current);
    packages.install(old, old_deb, true);
    verify_old();
    packages.purge(old);
    prove_systemd_conflict(directory.path);

    const Json provenance = {{"schema", 1}, {"source_sha", sha}, {"previous_sha", previous_sha}, {"os_image", image}};
    auto migration = provenance;
    migration.update(Json{{"legacy_package", old.name}, {"twilight_package", current.name},
        {"legacy_hub_sha256", old_hash}, {"twilight_hub_sha256", new_hash},
        {"actual_two_distinct_package_names", true}, {"clean_old_name_install", true},
        {"new_name_refused_without_explicit_old_purge", true}, {"failed_new_install_refused_and_old_name_restored", true},
        {"explicit_old_to_new_migration", true}, {"legacy_install_refused_while_twilight_installed", true},
        {"actual_new_to_old_name_rollback", true}, {"binary_and_account_admin_hashes_verified", true},
        {"inert_package_units_not_enabled_or_active", true}, {"systemd_owner_marker_required", true},
        {"systemd_conflict_stopped_old_without_parallel_activation", true},
        {"synthetic_systemd_rollback_restored_old", true}, {"production_deployment_or_migration_claim", false}});
    save(fs::path(report_dir) / "twilight-stage4-name-migration.json", migration);
    auto gate = provenance;
    gate.update(Json{{"two_distinct_package_names_transition_verified", true},
        {"negative_and_failed_transition_refused_without_silent_replacement", true},
        {"actual_old_new_old_package_and_unit_rehearsal_verified", true}, {"github_hosted_ci_only", !image.starts_with("debian-")}, {"debian_kvm_guest_only", image.starts_with("debian-")},
        {"production_upgrade_or_migration_authorized", false}});
    save(fs::path(report_dir) / "twilight-stage4-migration-gate.json", gate);
    std::cout << "GitHub-hosted two-package transition and synthetic systemd rollback passed\n";
}
} // namespace

int main(int argc, char** argv) {
    return beta_test::test_main([&] {
        process_test::require(argc == 7, "Usage: dc24h_stage4_migration_process_tests SOURCE HUB OLD OLD-CHECKOUT ADMIN OLD-ADMIN");
        run(std::filesystem::canonical(argv[1]), std::filesystem::canonical(argv[2]), std::filesystem::canonical(argv[3]),
            std::filesystem::canonical(argv[4]), std::filesystem::canonical(argv[5]), std::filesystem::canonical(argv[6]));
    });
}
