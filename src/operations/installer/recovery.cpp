#include "recovery.hpp"

#include "../command.hpp"

#include "client.hpp"
#include "dc24h/storage/file.hpp"
#include "support.hpp"

#include <fcntl.h>

namespace dc24h::installer {
namespace {
using namespace upgrade;
using storage::FileDescriptor;

std::optional<std::string> hub_home(const Json& value) {
    return value.is_null() ? std::nullopt : std::optional(value.get<std::string>());
}

Json database_operation(const Json& args) {
    const auto operation = args.at(0).get<std::string>();
    const auto database = local_client(args.at(1).get<std::string>());
    if (operation == "check") {
        return nullptr;
    }
    if (operation == "idle") {
        database->idle();
        return nullptr;
    }
    if (operation == "schemas") {
        return database->schemas();
    }
    const auto name = args.at(2).get<std::string>();
    if (operation == "sql") {
        return database->sql(args.at(3).get<std::string>(), name);
    }
    if (operation == "rows") {
        return database->rows(args.at(3).get<std::string>(), name);
    }
    if (operation == "current-release") {
        return current_release(*database, name);
    }
    if (operation == "current-inventory") {
        return current_inventory(*database, name);
    }
    if (operation == "verify-installation") {
        verify_installation(*database, name, args.at(3).get<std::string>());
        return nullptr;
    }
    if (operation == "capture-grants") {
        return capture_grants(*database, name, args.at(3).get<std::string>(), args.at(4).get<std::string>());
    }
    if (operation == "restore-grants") {
        restore_grants(*database, args.at(3));
        return nullptr;
    }
    if (operation == "dump") {
        return database->dump(name, args.at(3).get<std::string>(), args.at(4).get<std::string>());
    }
    if (operation == "restore") {
        database->restore(args.at(3).get<std::string>(), args.at(4).get<std::string>(), name);
    } else if (operation == "drop" || operation == "create") {
        require(name != "mysql" && name != "sys" && name != "information_schema" &&
                name != "performance_schema", "Refusing system database");
        if (operation == "drop") {
            database->drop(name);
        } else {
            database->create(name);
        }
    } else {
        throw std::invalid_argument("Unknown recovery database operation");
    }
    return nullptr;
}
} // namespace

Json current_release(Database& database, const std::string& name) {
    const auto releases = database.rows(
        "SELECT JSON_OBJECT('id',id,'installation_id',installation_id,'release_name',release_name,'git_commit',git_commit,"
        "'hub_version',hub_version,'db_schema_version',db_schema_version,'native_migration_version',native_migration_version,"
        "'webadmin_migration_version',webadmin_migration_version) "
        "FROM dc24h_installed_releases WHERE is_current=TRUE;", name);
    require(releases.size() == 1, "Exactly one current installed release is required");
    return releases.at(0);
}

Json current_inventory(Database& database, const std::string& name) {
    const auto files = database.rows(
        "SELECT JSON_OBJECT('installed_path',f.installed_path,'component',f.component,'sha256',f.sha256,"
        "'file_size',f.file_size,'file_mode',f.file_mode,'is_secret',f.is_secret,'source_path',f.source_path) "
        "FROM dc24h_installed_files f JOIN dc24h_installed_releases r ON r.id=f.release_id "
        "WHERE r.is_current=TRUE ORDER BY f.installed_path;", name);
    require(!files.empty(), "Previous file inventory is missing");
    return files;
}

void verify_installation(Database& database, const std::string& name, const std::string& id) {
    require(database.sql("SELECT id FROM dc24h_installation;", name) == Strings{id},
            "Database does not belong to this installation");
}

Strings installed_unit_paths() {
    Strings paths;
    for (const auto& unit : managed_units()) {
        paths.push_back("/etc/systemd/system/" + unit);
    }
    return paths;
}

void remove_installed_units(const Json& indexed, const Strings& target_units) {
    require(::geteuid() == 0, "Managed unit retirement requires root");
    const FileDescriptor null(::open("/dev/null", O_RDONLY | O_CLOEXEC));
    remove_managed_units(installed_unit_paths(), indexed, target_units, verify_managed_file,
        [&](const Strings& retired) {
            Strings command{"/usr/bin/systemctl", "disable", "--"};
            command.insert(command.end(), retired.begin(), retired.end());
            run_command(std::move(command), null.get(), STDERR_FILENO, STDERR_FILENO, "Could not disable retired units");
        });
}

void check_stopped() {
    require(!fs::exists(fs::symlink_status("/etc/apache2/sites-enabled/dc24h-stage4-webadmin.conf")),
            "Disable the Stage IV Apache site first");
    for (const auto& unit : installation_units()) {
        const auto state = operations::command({"/usr/bin/systemctl", "show", "--property=ActiveState,DropInPaths", unit});
        require(state && (*state == "ActiveState=inactive\nDropInPaths=" || *state == "DropInPaths=\nActiveState=inactive"),
                "Stop services and review drop-ins: " + unit);
    }
    check_remote_gateway_stopped();
}

Strings recovery_paths(const std::optional<std::string>& home) {
    const auto paths = install_paths(home);
    if (home) {
        check_home(*home, false);
    }
    Strings result{"/etc/dc24h", "/etc/dc24h-stage3", "/var/lib/dc24h-stage3",
        "/var/lib/dc24h-stage4", "/var/lib/dc24h-stage4-auth", "/opt/dc24h",
        "/usr/local/share/dc24h/stage4", "/usr/local/sbin/dc24h-stage4-init",
        "/etc/sysusers.d/dc24h-stage4-webadmin.conf", "/etc/apache2/sites-available/dc24h-stage4-webadmin.conf"};
    const auto units = installed_unit_paths();
    result.insert(result.end(), units.begin(), units.end());
    result.push_back("/etc/apparmor.d/local/usr.bin.msmtp");
    const auto managed = paths.at("managed_trees").get<Strings>();
    result.insert(result.end(), managed.begin(), managed.end());
    if (!paths.at("ssl").is_null()) {
        result.push_back(paths.at("ssl").get<std::string>());
    }
    return result;
}

Json recovery_operation(std::string_view operation, const Json& args) {
    if (operation == "recovery-digest") {
        return digest(args.at(0).get<std::string>());
    }
    if (operation == "recovery-verify-file") {
        return verify_managed_file(args.at(0)).string();
    }
    if (operation == "recovery-check-publish") {
        check_publish_path(args.at(0).get<std::string>());
        return nullptr;
    }
    if (operation == "recovery-snapshot") {
        return snapshot_files(args.at(0).get<std::string>(), recovery_paths(hub_home(args.at(1))),
                              args.at(2).get<bool>());
    }
    if (operation == "recovery-retire") {
        return plan_files(args.at(0), args.at(1).get<std::set<std::string>>(), {}).at("retire");
    }
    if (operation == "recovery-describe-files") {
        return describe_installation_files(args.at(0));
    }
    if (operation == "recovery-validate-npm") {
        validate_npm_tree(args.at(0), args.at(1).get<bool>());
        return nullptr;
    }
    if (operation == "recovery-check-stopped") {
        check_stopped();
        return nullptr;
    }
    if (operation == "recovery-remove-units") {
        remove_installed_units(args.at(0), args.at(1).get<Strings>());
        return nullptr;
    }
    if (operation == "recovery-database") {
        require(::geteuid() == 0, "Database recovery requires root");
        return database_operation(args);
    }
    if (operation == "recovery-journal") {
        journal(args.at(0).get<std::string>(), args.at(1).get<std::string>(), args.at(2));
    } else if (operation == "recovery-restore") {
        restore_files(args.at(0).get<std::string>(), args.at(1).get<std::string>(), args.at(2).get<std::string>(),
                      recovery_paths(hub_home(args.at(3))));
    } else if (operation == "recovery-sync-directory") {
        const auto path = args.at(0).get<std::string>();
        const FileDescriptor directory(::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
        require(directory && ::fsync(directory.get()) == 0, "Cannot sync upgrade recovery directory");
    } else {
        throw std::invalid_argument("Unknown recovery operation");
    }
    return nullptr;
}
} // namespace dc24h::installer
