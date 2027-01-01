#include "web_database.hpp"

#include "client.hpp"
#include "dc24h/storage/file.hpp"
#include "release.hpp"

#include <algorithm>
#include <cerrno>
#include <fcntl.h>
#include <set>

namespace dc24h::installer {
namespace {
using nlohmann::json;
using upgrade::fs::path;
using upgrade::identifier;
using upgrade::require;
using storage::FileDescriptor;
using Names = std::set<std::string>;

const Names routines{"stage4_confirm_registration", "stage4_confirm_owner"};

void write(int descriptor, std::string_view contents) {
    require(descriptor >= 0, "Cannot open private installer database file");
    while (!contents.empty()) {
        const auto count = ::write(descriptor, contents.data(), contents.size());
        if (count < 0 && errno == EINTR) {
            continue;
        }
        require(count > 0, "Cannot write private installer database file");
        contents.remove_prefix(static_cast<std::size_t>(count));
    }
    require(::fsync(descriptor) == 0, "Cannot sync private installer database file");
}

std::string option_value(std::string_view value) {
    require(value.find_first_of("\r\n") == value.npos && value.find('\0') == value.npos,
            "Unsafe MariaDB option value");
    std::string result = "\"";
    for (const char c : value) {
        if (c == '\\' || c == '"') {
            result += '\\';
        }
        result += c;
    }
    return result + '"';
}

class Schema {
public:
    Schema(const json& connection, const upgrade::InterruptionCheck& check)
        : name_(connection.at("name").get<std::string>()),
          client_(upgrade::schema_client(connection.at("config").get<std::string>(),
              connection.at("socket").get<std::string>(), connection.at("host").get<std::string>(),
              connection.at("port").get<std::string>(), check)) {
        (void)identifier(name_);
    }

    json installed(const std::string& id) {
        const auto records = client_->rows(
            "SELECT JSON_OBJECT('id',installation_id,'version',hub_version,'native',native_migration_version,"
            "'webadmin',webadmin_migration_version,'release_id',id) "
            "FROM dc24h_installed_releases WHERE is_current=1 LIMIT 2;", name_);
        require(records.size() == 1 && records.at(0).at("id") == id &&
                query("SELECT id FROM dc24h_installation;") == upgrade::Strings{id},
                "The old database does not belong to this dc24h installation");
        return records.at(0);
    }

    json inventory(const json& release) {
        const auto& id = release.at("release_id");
        require(id.is_number_integer() && id >= 0, "Invalid installed release ID");
        return client_->rows("SELECT JSON_OBJECT('installed_path',installed_path,'component',component,"
            "'is_secret',is_secret,'source_path',source_path,'sha256',sha256,'file_mode',file_mode,'file_size',file_size) "
            "FROM dc24h_installed_files WHERE release_id=" + id.dump() + " ORDER BY installed_path;", name_);
    }

    void require_empty() {
        require(objects().empty() && procedures().empty() && events().empty(),
                "The destination database must already exist and be empty");
    }

    void restore(const path& source, const std::string& expected) {
        client_->restore(source, expected, name_);
    }

    json backup(const path& folder, const path& migrations) {
        check_schema();
        const auto tables = objects();
        const auto old_procedures = procedures();
        json ledger = json::array();
        for (const auto& line : query("SELECT version,checksum FROM dc24h_webadmin_schema_migrations ORDER BY version;")) {
            const auto tab = line.find('\t');
            require(tab != line.npos, "Invalid WebAdmin migration ledger");
            ledger.push_back({line.substr(0, tab), line.substr(tab + 1)});
        }
        const auto sql = shipped_procedures(migrations, ledger);
        const auto target = folder / "database.sql";
        client_->dump(name_, target, "tables");
        const FileDescriptor output(::open(target.c_str(), O_WRONLY | O_APPEND | O_NOFOLLOW | O_CLOEXEC));
        write(output.get(), '\n' + sql);
        return json::array({target.string(), upgrade::digest(target), tables, old_procedures});
    }

    void remove_new_objects(const Names& tables, const Names& previous_procedures) {
        check_schema();
        const auto current_tables = objects();
        const auto current_procedures = procedures();
        std::string removals;
        for (const auto& name : current_tables) {
            if (!tables.contains(name)) {
                removals += "DROP TABLE " + identifier(name) + ";\n";
            }
        }
        for (const auto& name : current_procedures) {
            if (!previous_procedures.contains(name)) {
                removals += "DROP PROCEDURE " + identifier(name) + ";\n";
            }
        }
        if (!removals.empty()) {
            query("SET FOREIGN_KEY_CHECKS=0;\n" + removals + "SET FOREIGN_KEY_CHECKS=1;");
        }
    }

private:
    upgrade::Strings query(const std::string& statement) {
        return client_->sql(statement, name_);
    }

    Names objects() {
        const auto rows = query("SELECT TABLE_NAME FROM information_schema.TABLES "
                                "WHERE TABLE_SCHEMA=DATABASE() ORDER BY TABLE_NAME;");
        for (const auto& row : rows) {
            (void)identifier(row);
        }
        return {rows.begin(), rows.end()};
    }

    Names procedures() {
        const auto rows = query("SELECT ROUTINE_NAME FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA=DATABASE();");
        return {rows.begin(), rows.end()};
    }

    upgrade::Strings events() {
        return query("SELECT EVENT_NAME FROM information_schema.EVENTS WHERE EVENT_SCHEMA=DATABASE();");
    }

    void check_schema() {
        require(query("SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() "
                      "AND (TABLE_TYPE<>'BASE TABLE' OR ENGINE<>'InnoDB');").empty() &&
                query("SELECT TRIGGER_NAME FROM information_schema.TRIGGERS "
                      "WHERE TRIGGER_SCHEMA=DATABASE();").empty() &&
                events().empty() && std::ranges::includes(routines, procedures()),
                "Browser upgrades support the dc24h InnoDB schema and its shipped procedures");
    }

    std::string name_;
    std::unique_ptr<upgrade::Database> client_;
};
} // namespace

json web_database(const json& args, const upgrade::InterruptionCheck& check) {
    const auto operation = args.at(0).get<std::string>();
    const auto& connection = args.at(1);
    if (operation == "configure") {
        const auto options = connection.at("config").get<std::string>();
        const auto contents = "[client]\nuser=" + option_value(args.at(2).get<std::string>()) +
            "\npassword=" + option_value(args.at(3).get<std::string>()) + '\n';
        const FileDescriptor file(::open(options.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
        write(file.get(), contents);
        return nullptr;
    }
    // A disconnected client may leave a write running on the server while rollback begins.
    const bool read_only = operation == "installed-release" || operation == "inventory" ||
        operation == "backup" || operation == "require-empty";
    Schema database(connection, read_only ? check : upgrade::InterruptionCheck{});
    if (operation == "installed-release") {
        return database.installed(args.at(2).get<std::string>());
    }
    if (operation == "inventory") {
        return database.inventory(args.at(2));
    }
    if (operation == "backup") {
        return database.backup(args.at(2).get<std::string>(), args.at(3).get<std::string>());
    }
    if (operation == "require-empty") {
        database.require_empty();
    } else if (operation == "restore") {
        database.restore(args.at(2).get<std::string>(), args.at(3).get<std::string>());
    } else if (operation == "remove-new-objects") {
        database.remove_new_objects(args.at(2).get<Names>(), args.at(3).get<Names>());
    } else {
        throw std::invalid_argument("Unknown browser database operation");
    }
    return nullptr;
}
} // namespace dc24h::installer
