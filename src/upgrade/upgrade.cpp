#include "upgrade.hpp"

#include "dc24h/storage/file.hpp"

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <fcntl.h>
#include <fstream>
#include <iomanip>
#include <map>
#include <memory>
#include <regex>
#include <sstream>
#include <tuple>
#include <unistd.h>

namespace dc24h::upgrade {
namespace {
using storage::FileDescriptor;

constexpr std::array code_roots{
    "/opt/dc24h/bin", "/opt/dc24h/scripts", "/opt/dc24h/database/stage4",
    "/opt/dc24h/webadmin/dist", "/usr/local/share/dc24h/stage4"};
constexpr auto npm_root = "/opt/dc24h/webadmin/node_modules";

bool safe_path(const fs::path& path, const std::string& value) {
    return path.is_absolute() && path.lexically_normal().native() == value &&
           std::ranges::find(path, fs::path("..")) == path.end() &&
           (path == "/" || !path.filename().empty()) && value.find('\0') == value.npos;
}

bool inside(const fs::path& path, const fs::path& root) {
    const auto [root_end, path_end] = std::ranges::mismatch(root, path);
    (void)path_end;
    return root_end == root.end();
}

bool inside_lexically(const std::string& value, const fs::path& root) {
    const fs::path path(value);
    return path.is_absolute() && std::ranges::find(path, fs::path("..")) == path.end() && inside(path, root);
}

bool trusted_directory(const struct stat& status) {
    return S_ISDIR(status.st_mode) && status.st_uid == 0 && (status.st_mode & 0022) == 0;
}

void check_parents(const fs::path& path, bool allow_missing) {
    for (auto parent = path.parent_path(); !parent.empty();) {
        struct stat status{};
        if (::lstat(parent.c_str(), &status) != 0) {
            require(allow_missing && errno == ENOENT, "Cannot inspect managed destination parent");
        } else {
            require(trusted_directory(status), "Untrusted managed directory: " + parent.string());
        }
        const auto next = parent.parent_path();
        if (parent == next) {
            break;
        }
        parent = next;
    }
}

bool present(const fs::path& file) {
    std::error_code error;
    const auto status = fs::symlink_status(file, error);
    require(!error || error == std::errc::no_such_file_or_directory, "Cannot inspect managed path");
    return fs::exists(status);
}

bool true_flag(const Json& value) {
    if (value.is_boolean()) {
        return value.get<bool>();
    }
    require(value.is_number_integer() && (value == 0 || value == 1), "Invalid inventory secrecy flag");
    return value == 1;
}

void write_all(int fd, std::string_view data) {
    while (!data.empty()) {
        const auto written = ::write(fd, data.data(), data.size());
        if (written < 0 && errno == EINTR) {
            continue;
        }
        require(written > 0, "Cannot write upgrade journal");
        data.remove_prefix(static_cast<std::size_t>(written));
    }
}

class TemporaryJournal {
public:
    explicit TemporaryJournal(const fs::path& folder)
        : path_((folder / ".upgrade-XXXXXX").string()), output_(::mkostemp(path_.data(), O_CLOEXEC)) {
        require(static_cast<bool>(output_), "Cannot create temporary upgrade journal");
    }

    ~TemporaryJournal() {
        (void)::unlink(path_.c_str());
    }

    void publish(const fs::path& target, std::string_view data) const {
        write_all(output_.get(), data);
        require(::fsync(output_.get()) == 0 && ::rename(path_.c_str(), target.c_str()) == 0,
                "Cannot publish upgrade journal");
    }

private:
    std::string path_;
    FileDescriptor output_;
};

std::string sql_token(const Json& value) {
    return value.is_string() ? value.get<std::string>() : value.dump();
}

std::uint64_t row_count(Database& db, const std::string& name, const std::string& table) {
    const auto result = db.sql("SELECT COUNT(*) FROM " + identifier(table) + ";", name);
    require(result.size() == 1 && !result[0].empty() &&
            result[0].find_first_not_of("0123456789") == std::string::npos, "Malformed row count");
    return std::stoull(result[0]);
}

Strings table_names(const Json& tables) {
    Strings output;
    for (const auto& table : tables) {
        output.push_back(table.at("name").get<std::string>());
    }
    return output;
}

void verify_foreign_keys(Database& scratch, const std::string& name) {
    const auto keys = scratch.rows(
        "SELECT JSON_OBJECT('table',TABLE_NAME,'constraint',CONSTRAINT_NAME,'column',COLUMN_NAME,"
        "'ref_table',REFERENCED_TABLE_NAME,'ref_column',REFERENCED_COLUMN_NAME,"
        "'ref_schema',REFERENCED_TABLE_SCHEMA) FROM information_schema.KEY_COLUMN_USAGE "
        "WHERE TABLE_SCHEMA=DATABASE() AND REFERENCED_TABLE_NAME IS NOT NULL "
        "ORDER BY TABLE_NAME,CONSTRAINT_NAME,ORDINAL_POSITION;", name);
    std::map<std::tuple<std::string, std::string, std::string>, std::vector<Json>> groups;
    for (const auto& key : keys) {
        require(key.at("ref_schema") == name, "Cross-schema foreign key is not supported");
        groups[{key.at("table").get<std::string>(), key.at("constraint").get<std::string>(),
                key.at("ref_table").get<std::string>()}].push_back(key);
    }
    for (const auto& [key, columns] : groups) {
        std::string match, non_null;
        for (const auto& column : columns) {
            const auto delim = match.empty() ? "" : " AND ";
            const auto child = identifier(column.at("column").get<std::string>());
            const auto parent = identifier(column.at("ref_column").get<std::string>());
            match += delim + ("p." + parent + "=c." + child);
            non_null += delim + ("c." + child + " IS NOT NULL");
        }
        require(scratch.sql("SELECT COUNT(*) FROM " + identifier(std::get<0>(key)) + " c WHERE " +
                            non_null + " AND NOT EXISTS (SELECT 1 FROM " + identifier(std::get<2>(key)) +
                            " p WHERE " + match + ");", name) == Strings{"0"}, "Foreign-key integrity check failed");
    }
}
} // namespace

void require(bool condition, std::string_view message) {
    if (!condition) {
        throw Error(std::string(message));
    }
}

std::string identifier(std::string_view name) {
    constexpr std::string_view characters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_";
    require(!name.empty() && name.size() <= 64 && name.find_first_not_of(characters) == name.npos,
            "Unsafe SQL identifier");
    constexpr char quote = 96;
    return quote + std::string(name) + quote;
}

fs::path canonical_path(const std::string& value, bool leaf_may_be_link) {
    const fs::path path(value);
    require(safe_path(path, value), "Noncanonical inventory path");
    const auto check = leaf_may_be_link ? path.parent_path() : path;
    std::error_code error;
    const auto resolved = fs::canonical(check, error);
    require(!error && check == resolved, "Missing managed path or symlink: " + value);
    return path;
}

void check_publish_path(const std::string& value) {
    const fs::path path(value);
    require(safe_path(path, value), "Noncanonical destination");
    check_parents(path, true);
    if (present(path)) {
        (void)canonical_path(value);
    }
}

std::string digest(const fs::path& path) {
    std::ifstream input(path, std::ios::binary);
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    require(input.good() && context && EVP_DigestInit_ex(context.get(), EVP_sha256(), nullptr) == 1,
            "Cannot hash upgrade file");
    std::array<char, 65536> bytes{};
    while (input.read(bytes.data(), static_cast<std::streamsize>(bytes.size())) || input.gcount() > 0) {
        require(EVP_DigestUpdate(context.get(), bytes.data(), static_cast<std::size_t>(input.gcount())) == 1,
                "Cannot hash upgrade file contents");
    }
    std::array<unsigned char, EVP_MAX_MD_SIZE> hash{};
    unsigned size = 0;
    require(input.eof() && !input.bad() && EVP_DigestFinal_ex(context.get(), hash.data(), &size) == 1,
            "Cannot finish hashing upgrade file");
    constexpr std::string_view digits = "0123456789abcdef";
    std::string result;
    result.reserve(size * 2U);
    for (unsigned index = 0; index < size; ++index) {
        result.push_back(digits[hash[index] >> 4U]);
        result.push_back(digits[hash[index] & 15U]);
    }
    return result;
}

Json plan_files(const Json& old, const std::set<std::string>& new_paths, const Strings& units) {
    require(old.is_array(), "Previous inventory must be an array");
    std::set<std::string> old_paths, existing, retire, preserve, npm;
    for (const auto& entry : old) {
        const auto value = entry.at("installed_path").get<std::string>();
        require(old_paths.insert(value).second, "Duplicate paths in previous inventory");
        const auto component = entry.value("component", std::string{});
        const bool code = component == "hub" || component == "script" || component == "database" || component == "webadmin";
        const bool in_npm = inside_lexically(value, npm_root);
        const bool is_unit = std::ranges::find(units, value) != units.end();
        if (in_npm) {
            npm.insert(value);
        }
        if (new_paths.contains(value)) {
            existing.insert(value);
        } else if (is_unit || (code && !true_flag(entry.at("is_secret")) &&
                   std::ranges::any_of(code_roots, [&](const auto* root) { return inside_lexically(value, root); }))) {
            retire.insert(value);
        } else if (!in_npm) {
            preserve.insert(value);
        }
    }
    Strings added;
    std::ranges::set_difference(new_paths, old_paths, std::back_inserter(added));
    return {{"new", added}, {"existing", existing}, {"retire", retire}, {"preserve", preserve}, {"npm_replace", npm}};
}

void journal(const fs::path& folder, std::string_view phase, const Json& fields) {
    const auto target = folder / "upgrade.json";
    Json data = Json::object();
    if (present(target)) {
        std::ifstream previous(target);
        require(previous.good(), "Cannot read upgrade journal");
        previous >> data;
    }
    require(data.is_object() && fields.is_object(), "Invalid upgrade journal");
    data.update(fields);
    data["phase"] = phase;
    const TemporaryJournal temporary(folder);
    temporary.publish(target, data.dump(2) + '\n');
    const FileDescriptor directory(::open(folder.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    require(directory && ::fsync(directory.get()) == 0, "Cannot sync upgrade journal directory");
}

fs::path verify_managed_file(const Json& entry) {
    const auto path = canonical_path(entry.at("installed_path").get<std::string>());
    check_parents(path, false);
    struct stat status{};
    require(::lstat(path.c_str(), &status) == 0 && S_ISREG(status.st_mode) && status.st_nlink == 1 && status.st_uid == 0,
            "Not an immutable root-owned regular file");
    std::ostringstream mode;
    mode << std::oct << std::setfill('0') << std::setw(4) << (status.st_mode & 07777U);
    require(entry.at("sha256") == digest(path) && entry.at("file_size") == status.st_size &&
            entry.at("file_mode") == mode.str(), "Locally modified file; review before upgrade");
    return path;
}

void remove_managed_units(const Strings& units, const Json& indexed, const Strings& target_units,
                          const std::function<fs::path(const Json&)>& verify,
                          const std::function<void(const Strings&)>& disable) {
    std::vector<fs::path> paths;
    Strings retire;
    for (const auto& value : units) {
        if (present(value)) {
            require(indexed.contains(value), "Unit is missing from the installed inventory: " + value);
            const auto path = verify(indexed.at(value));
            if (std::ranges::find(target_units, path.filename().string()) == target_units.end()) {
                retire.push_back(path.filename().string());
            }
            paths.push_back(path);
        }
    }
    if (!retire.empty()) {
        disable(retire);
    }
    for (const auto& path : paths) {
        require(fs::remove(path), "Cannot remove managed unit");
    }
}

void assert_scratch(Database& source, Database& scratch, const std::string& name, bool empty) {
    const auto prod = source.info();
    const auto test = scratch.info();
    const fs::path old = prod.at("datadir").get<std::string>();
    const fs::path target = test.at("datadir").get<std::string>();
    require(!fs::equivalent(old, target) && !inside(fs::canonical(old), fs::canonical(target)) &&
            !inside(fs::canonical(target), fs::canonical(old)) && prod.at("version") == test.at("version"),
            "Scratch must use a distinct datadir and the same MariaDB version");
    auto events = sql_token(test.at("events"));
    std::ranges::transform(events, events.begin(), [](unsigned char ch) { return static_cast<char>(std::toupper(ch)); });
    require(sql_token(test.at("network")) == "1" && sql_token(test.at("binlog")) == "0" &&
            (events == "OFF" || events == "DISABLED" || events == "0"),
            "Scratch must be socket-only, without binlog or events");
    std::set<std::string> allowed{"mysql", "information_schema", "performance_schema", "sys"};
    if (!empty) {
        allowed.insert(name);
    }
    require(std::ranges::includes(allowed, scratch.schemas()), "Scratch contains unexpected databases");
    scratch.idle();
}

std::string normalized_schema(const fs::path& path) {
    require(fs::file_size(path) <= 16U * 1024U * 1024U, "Schema dump is too large");
    std::ifstream input(path, std::ios::binary);
    require(input.good(), "Cannot read schema dump");
    static const std::regex increments(R"((^|\n)(\) ENGINE=[a-zA-Z0-9_]+) AUTO_INCREMENT=[0-9]+)");
    const std::string original{std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
    return std::regex_replace(original, increments, "$1$2");
}

void check_tables(const Json& tables) {
    require(tables.is_array() && !tables.empty(), "Migration requires a set of InnoDB tables");
    std::set<std::string> names;
    for (const auto& row : tables) {
        require(row.at("type") == "BASE TABLE" && row.at("engine") == "InnoDB",
                "Unexpected non-InnoDB table or view; explicit migration required");
        const auto name = row.at("name").get<std::string>();
        (void)identifier(name);
        require(names.insert(name).second, "Duplicate table metadata");
    }
}

RebuiltDatabase rebuild_database(Database& source, Database& scratch, const std::string& name,
                                 const fs::path& folder, const std::function<void()>& migrate,
                                 const fs::path& original, const std::string& original_hash) {
    assert_scratch(source, scratch, name, true);
    scratch.restore(original, original_hash);
    const auto source_hash = source.dump(name, folder / "original-data.sql", "data");
    require(scratch.dump(name, folder / "restored-data.sql", "data") == source_hash,
            "Restored backup differs from the source database");
    const auto original_tables = scratch.tables(name);
    check_tables(original_tables);
    std::map<std::string, std::uint64_t> rows;
    for (const auto& table : table_names(original_tables)) {
        rows.emplace(table, row_count(scratch, name, table));
    }
    migrate();
    const auto tables = scratch.tables(name);
    check_tables(tables);
    const auto target_names = table_names(tables);
    for (const auto& [table, count] : rows) {
        require(std::ranges::find(target_names, table) != target_names.end(), "Migration removed an existing table");
        require(row_count(scratch, name, table) >= count, "Migration removed existing rows: " + table);
    }
    const auto migrated_data = folder / "migrated-data.sql";
    const auto migrated_schema = folder / "migrated-schema.sql";
    const auto data_hash = scratch.dump(name, migrated_data, "data");
    scratch.dump(name, migrated_schema, "schema");

    assert_scratch(source, scratch, name, false);
    scratch.drop(name);
    scratch.create(name);
    migrate();
    const auto clean = scratch.tables(name);
    check_tables(clean);
    const auto clean_names = table_names(clean);
    require(target_names == clean_names, "Clean catalog and migrated backup have different tables");
    const auto clean_schema = folder / "clean-schema.sql";
    scratch.dump(name, clean_schema, "schema");
    require(normalized_schema(clean_schema) == normalized_schema(migrated_schema),
            "Clean catalog and migrated backup have different DDL; explicit transform required");
    std::string clear = "SET FOREIGN_KEY_CHECKS=0;\n";
    for (auto table = clean_names.rbegin(); table != clean_names.rend(); ++table) {
        clear += "DELETE FROM " + identifier(*table) + ";\n";
    }
    scratch.sql(clear + "SET FOREIGN_KEY_CHECKS=1;", name);
    scratch.restore(migrated_data, data_hash, name);
    for (const auto& table : tables) {
        if (!table.at("next").is_null()) {
            const auto value = sql_token(table.at("next"));
            require(!value.empty() && value.find_first_not_of("0123456789") == value.npos, "Invalid AUTO_INCREMENT");
            scratch.sql("ALTER TABLE " + identifier(table.at("name").get<std::string>()) +
                        " AUTO_INCREMENT=" + value + ';', name);
        }
    }
    require(scratch.tables(name) == tables, "Table metadata or AUTO_INCREMENT changed");
    require(scratch.dump(name, folder / "clean-data.sql", "data") == data_hash,
            "Clean schema data differs from the migrated backup");
    verify_foreign_keys(scratch, name);
    const auto prepared = folder / "prepared.sql";
    return {prepared, scratch.dump(name, prepared), data_hash};
}

} // namespace dc24h::upgrade
