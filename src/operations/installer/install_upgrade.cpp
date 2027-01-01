#include "install_upgrade.hpp"

#include "client.hpp"
#include "deployment.hpp"
#include "recovery.hpp"
#include "release.hpp"
#include "stage4.hpp"
#include "support.hpp"

#include <algorithm>
#include <exception>
#include <iostream>
#include <stdexcept>

namespace dc24h::installer {
namespace {
using upgrade::Database;
using upgrade::digest;
using upgrade::journal;
using upgrade::plan_files;
using upgrade::verify_managed_file;

void clean_source(const fs::path& source, const Json& commit) {
    require(commit.is_string() && release_metadata(source).at("git_commit") == commit &&
        trim(capture({"git", "-C", source.string(), "status", "--porcelain", "--untracked-files=normal"})).empty(),
        "Use an unchanged, committed source checkout");
}

void require_unchanged(Database& database, const std::string& name, const Json& current,
                       const Json& inventory, const std::string& record) {
    require(current_release(database, name) == current && current_inventory(database, name) == inventory &&
            read_owned(installer_record) == record, "Installation changed during upgrade");
}

Strings enabled_units() {
    Strings result;
    for (const auto& unit : managed_units()) {
        if (trim(capture({"systemctl", "show", "--property=UnitFileState", "--value", unit})) == "enabled") {
            result.push_back(unit);
        }
    }
    return result;
}

void restore_unit_state(const Strings& enabled) {
    run({"systemctl", "daemon-reload"});
    if (!enabled.empty()) {
        Strings args{"systemctl", "enable"};
        args.insert(args.end(), enabled.begin(), enabled.end());
        run(std::move(args));
    }
    reload_msmtp_profile();
}

void verify_destination(const std::string& path, const Json& indexed) {
    upgrade::check_publish_path(path);
    if (exists_entry(path)) {
        require(indexed.contains(path), "Untracked destination: " + path);
        (void)verify_managed_file(indexed.at(path));
    }
}

Json file_checks(std::set<std::string> paths, const Json& retire, const Json& inventory,
    const Json& indexed, bool allow_legacy_inventory) {
    const auto retired_paths = retire.get<Strings>();
    paths.insert(retired_paths.begin(), retired_paths.end());
    Json destination_issues = Json::array();
    for (const auto& path : paths) {
        try {
            verify_destination(path, indexed);
        } catch (const std::runtime_error& error) {
            destination_issues.push_back({{"path", path}, {"reason", error.what()}});
        }
    }
    Json npm_issue = nullptr;
    try {
        upgrade::validate_npm_tree(inventory, allow_legacy_inventory);
    } catch (const std::runtime_error& error) {
        npm_issue = error.what();
    }
    return {{"destination_issues", std::move(destination_issues)}, {"npm_issue", std::move(npm_issue)}};
}
} // namespace

std::set<std::string> inventory_paths(const Json& manifest) {
    std::set<std::string> result;
    for (const auto& file : manifest) {
        require(result.insert(file.at("installed_path").get<std::string>()).second, "Duplicate inventory destination");
    }
    return result;
}

Json index_inventory(const Json& inventory) {
    Json result = Json::object();
    for (const auto& file : inventory) {
        const auto path = file.at("installed_path").get<std::string>();
        require(!result.contains(path), "Duplicate paths in previous inventory");
        result[path] = file;
    }
    return result;
}

void verify_destinations(const std::set<std::string>& paths, const Json& indexed) {
    for (const auto& path : paths) {
        verify_destination(path, indexed);
    }
}

void remove_retired_files(const Json& planned, const Json& indexed) {
    for (const auto& entry : planned.at("retire")) {
        const auto path = entry.get<std::string>();
        if (exists_entry(path)) {
            require(fs::remove(verify_managed_file(indexed.at(path))), "Cannot remove retired file: " + path);
        }
    }
}

FileSnapshot snapshot(const fs::path& folder, const Strings& paths, bool installed) {
    const auto saved = upgrade::snapshot_files(folder, paths, installed, check_interrupted);
    return {saved.at(0).get<std::string>(), saved.at(1).get<std::string>()};
}

void recovery_journal(const fs::path& folder, std::string_view phase, const Json& fields) {
    try {
        journal(folder, phase, fields);
    } catch (const std::exception&) {
        std::cerr << "Cannot update recovery journal: " << phase << '\n';
    }
}

void run_offline_upgrade(const fs::path& source, const fs::path& support, const OfflineUpgrade& options) {
    require_install_host("Upgrade requires root on Debian/Ubuntu.");
    auto settings = load_install_settings(parse_config_file(options.config), detected_cpus(), false);
    require(!settings.reset_install && !settings.reset_database, "Reset flags must be false in upgrade mode");
    const auto& db = settings.db;
    const auto& name = db.name;
    require(!db.socket.empty() && db.local() && settings.db_admin == "root" && settings.db_admin_password.empty(),
            "Upgrade supports local root socket authentication only");
    const auto record_bytes = read_owned(installer_record);
    require(record_bytes.has_value(), "No existing installer record");
    auto record = read_json(*record_bytes);
    validate_installation_record(record);
    const auto id = record.at("id").get<std::string>();
    const auto saved_home = optional_string(record.at("plan").value("hub_home", Json(nullptr)));
    require(!settings.hub_home || settings.hub_home == saved_home, "Upgrade uses the hub home recorded at installation");
    settings.hub_home = saved_home;
    const InstallPaths paths(saved_home);
    paths.check();
    const auto plan = installation_plan(settings);
    require(plan_with_added_listeners(record.at("plan"), plan.at("hub")) == plan,
            "Upgrade cannot change installation identity or endpoint settings");

    const auto metadata = release_metadata(source);
    const auto& commit = metadata.at("git_commit");
    clean_source(source, commit);
    const auto manifest = read_upgrade_manifest(source);
    const auto source_database = upgrade::local_client(db.socket, check_interrupted);
    verify_installation(*source_database, name, id);
    const auto current = current_release(*source_database, name);
    require(current.at("installation_id") == id, "Current release identity mismatch");
    require_upgrade_path(manifest, {{"version", current.at("hub_version")},
        {"native", current.at("native_migration_version")}, {"webadmin", current.at("webadmin_migration_version")}});
    const auto old = current_inventory(*source_database, name);
    const auto node = settings.node / "bin/node";
    auto planned = inventory_paths(planned_manifest(source, node));
    const auto units = release_services(source).at("units").get<Strings>();
    planned.insert((systemd_directory / units.front()).string());
    const auto services = installed_unit_paths();
    const auto changes = plan_files(old, planned, services);
    const auto indexed = index_inventory(old);
    auto destinations = planned;
    destinations.insert(services.begin(), services.end());
    if (options.mode == UpgradeMode::plan) {
        std::cout << Json{{"mode", "plan"}, {"database", name}, {"current", current}, {"target", metadata},
            {"files", changes},
            {"file_checks", file_checks(destinations, changes.at("retire"), old, indexed, options.allow_legacy_inventory)},
            {"note", "npm dependency tree is separately managed by npm ci"}}.dump(2) << '\n';
        return;
    }
    require(!options.scratch_socket.empty(), "Provide --upgrade-scratch-socket");
    require(options.mode != UpgradeMode::apply || options.confirmed, "Apply requires --confirm-upgrade");
    require(options.mode != UpgradeMode::apply || current.at("git_commit") != commit,
            "Target Git source is already installed; no destructive reinstall");
    require(missing_packages(true).empty(), "Install required OS packages before upgrade");

    const auto scratch = upgrade::local_client(options.scratch_socket);
    const InstallLock lock;
    check_stopped();
    source_database->idle();
    auto schemas = source_database->schemas();
    for (const auto& item : {name, std::string("mysql"), std::string("information_schema"),
                            std::string("performance_schema"), std::string("sys")}) {
        schemas.erase(item);
    }
    require(schemas.empty(), "Production MariaDB is not dedicated to dc24h");
    upgrade::assert_scratch(*source_database, *scratch, name, true);
    require_unchanged(*source_database, name, current, old, *record_bytes);
    validate_node(settings.node);
    const auto [uid, gid] = hub_identity();
    require(read_owned(paths.hub_state / "database.password", 0600, uid, gid) == db.password,
            "Hub SQL password differs from existing installation");
    check_install_endpoints(source, settings, paths);
    const auto owners = source_database->sql(
        "SELECT CONVERT(name USING utf8mb4) FROM dc24h_accounts WHERE role='owner' ORDER BY BINARY name;", name);
    Strings expected{settings.webadmin_owner, settings.hub_owner};
    std::ranges::sort(expected);
    require(owners == expected, "Both existing Owners are required");
    verify_destinations(destinations, indexed);
    upgrade::validate_npm_tree(old, options.allow_legacy_inventory);
    verify_destinations(changes.at("retire").get<std::set<std::string>>(), indexed);

    ensure_backup_directory();
    const auto folder = make_private_directory(backup_directory, name + "-upgrade-");
    sync_directory(backup_directory);
    std::cout << "Private upgrade recovery bundle: " << folder.string() << std::endl;
    journal(folder, "preparing", {{"database", name}, {"old", current}, {"target", metadata}});
    const WorkDirectory build("/var/tmp", "dc24h-upgrade-build-");
    build_release(source, build.path, settings.jobs);
    prepare_stage4_release(source, build.path, settings.node);
    clean_source(source, commit);
    check_stopped();
    source_database->idle();
    const auto old_sql = folder / "original.sql";
    const auto old_hash = source_database->dump(name, old_sql);
    const auto tracked_paths = recovery_paths(saved_home);
    const auto files = snapshot(folder, tracked_paths);
    const auto grants = upgrade::capture_grants(*source_database, name, id, db.user);
    const auto grants_path = folder / "grants.json";
    publish(grants_path, grants.dump() + '\n');
    const auto grants_hash = digest(grants_path);
    journal(folder, "backed-up", {{"original_sha256", old_hash}, {"files_sha256", files.hash}, {"grants_sha256", grants_hash}});

    const auto migrate = [&] {
        upgrade::assert_scratch(*source_database, *scratch, name, false);
        const auto initializer = source / stage4_webadmin_bundle_directory(source) / "stage4-init.mjs";
        run({node, initializer, "--upgrade-schema", options.scratch_socket,
            name, id, (build.path / "dc24h").string(), source.string(),
            source_database->info().at("datadir").get<std::string>()});
    };
    const auto prepared = upgrade::rebuild_database(*source_database, *scratch, name, folder, migrate, old_sql, old_hash);
    journal(folder, "qualified", {{"prepared_sha256", prepared.prepared_hash}, {"data_sha256", prepared.data_hash}});
    if (options.mode == UpgradeMode::prepare) {
        std::cout << "Restore and clean-schema rehearsal completed; production unchanged.\n";
        return;
    }
    clean_source(source, commit);
    check_stopped();
    source_database->idle();
    require_unchanged(*source_database, name, current, old, *record_bytes);
    const auto original_data = digest(folder / "original-data.sql");
    require(source_database->dump(name, folder / "before-switch-data.sql", "data") == original_data,
            "Source data changed after backup");
    require(digest(files.archive) == files.hash && digest(old_sql) == old_hash &&
            digest(prepared.prepared) == prepared.prepared_hash && digest(grants_path) == grants_hash,
            "Recovery bundle changed");
    require(upgrade::capture_grants(*source_database, name, id, db.user) == grants, "SQL grants changed after backup");
    const auto archive_size = fs::file_size(files.archive);
    for (const auto& path : tracked_paths) {
        if (fs::exists(path)) {
            require(fs::space(path).available >= archive_size + 64 * 1024 * 1024, "Insufficient file recovery space");
        }
    }
    run({"tar", "--acls", "--xattrs", "--numeric-owner", "-C", "/", "-df", files.archive});
    const auto enabled = enabled_units();
    const auto production = upgrade::local_client(db.socket);
    bool files_changed = false;
    bool db_changed = false;
    try {
        upgrade::validate_npm_tree(old, options.allow_legacy_inventory);
        verify_destinations(destinations, indexed);
        journal(folder, "publishing-files", Json::object());
        files_changed = true;
        remove_installed_units(indexed, units);
        if (exists_entry(apache_site)) {
            fs::remove(verify_managed_file(indexed.at(apache_site.string())));
        }
        run({"systemctl", "daemon-reload"});
        configure_certificates(source, settings, paths);
        auto published = publish_release(support, source, build.path, settings, true);
        auto new_paths = inventory_paths(published);
        new_paths.insert((systemd_directory / units.front()).string());
        require(std::ranges::includes(new_paths, planned), "Published manifest is incomplete");
        remove_retired_files(plan_files(old, new_paths, services), indexed);
        clean_source(source, commit);
        check_stopped();
        source_database->idle();
        verify_installation(*source_database, name, id);
        require(source_database->dump(name, folder / "last-source-data.sql", "data") == original_data,
                "Source changed before cutover");
        check_interrupted();
        journal(folder, "rebuilding-database", Json::object());
        db_changed = true;
        production->drop(name);
        production->restore(prepared.prepared, prepared.prepared_hash);
        check_interrupted();
        // Let verification close its database session before rollback can begin.
        verify_installation(*production, name, id);
        require(production->dump(name, folder / "installed-data.sql", "data") == prepared.data_hash,
                "Restored production data differs from qualified scratch data");
        settings.hub_owner_cid.clear();
        bootstrap(source, record, settings);
        install_hub(source, settings, paths, true, true);
        if (record.at("plan") != plan) {
            record["plan"] = plan;
            publish_installation_record(record, true);
        }
        const auto summary = record_inventory(source, record, settings, std::move(published));
        require(summary.at("db_schema_version") == metadata.at("db_schema_version"),
                "Installed schema label does not match target");
        journal(folder, "installed-offline", {{"result", summary}});
        std::cout << summary.dump(2) << "\nUpgrade prepared offline; verify services before explicitly activating.\n";
    } catch (...) {
        const auto failure = std::current_exception();
        recover_from_interrupt();
        recovery_journal(folder, "rollback-required");
        try {
            check_stopped();
        } catch (const std::exception& error) {
            recovery_journal(folder, "rollback-failed", {{"failure", "services-not-stopped"}});
            std::cerr << "Cannot begin rollback: " << error.what() << '\n';
            std::rethrow_exception(failure);
        }
        Strings failures;
        if (db_changed) {
            try {
                production->idle();
                require(digest(old_sql) == old_hash, "Rollback SQL hash mismatch");
                if (production->schemas().contains(name)) {
                    production->drop(name);
                }
                production->restore(old_sql, old_hash);
                verify_installation(*production, name, id);
                require(production->dump(name, folder / "rollback-data.sql", "data") == original_data,
                        "SQL rollback verification failed");
            } catch (const std::exception&) {
                failures.push_back("database");
            }
        }
        if (files_changed) {
            try {
                upgrade::restore_files(folder, files.archive, files.hash, tracked_paths);
                restore_unit_state(enabled);
            } catch (const std::exception&) {
                failures.push_back("files");
            }
        }
        if (db_changed && failures.empty()) {
            try {
                require(digest(grants_path) == grants_hash, "Grant backup checksum mismatch");
                upgrade::restore_grants(*production, read_json(read_file(grants_path)));
                run({"runuser", "-u", "dc24h-stage3", "--", "/opt/dc24h/bin/dc24h", "--config",
                    (paths.hub / "dc24h.ini").string(), "--database-status"});
            } catch (const std::exception&) {
                failures.push_back("grants-or-database-status");
            }
        }
        recovery_journal(folder, failures.empty() ? "rolled-back-offline" : "rollback-failed", {{"failures", failures}});
        if (!failures.empty()) {
            std::cerr << "Rollback incomplete; keep services stopped and use the recovery bundle.\n";
        }
        throw;
    }
}

} // namespace dc24h::installer
