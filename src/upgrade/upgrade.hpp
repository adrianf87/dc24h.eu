#pragma once

#include <filesystem>
#include <functional>
#include <stdexcept>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

namespace dc24h::upgrade {
namespace fs = std::filesystem;
using Json = nlohmann::json;
using Strings = std::vector<std::string>;
using InterruptionCheck = std::function<void()>;

class Error : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

void require(bool condition, std::string_view message);
std::string identifier(std::string_view name);
fs::path canonical_path(const std::string& value, bool leaf_may_be_link = false);
void check_publish_path(const std::string& value);
std::string digest(const fs::path& path);
Json plan_files(const Json& old, const std::set<std::string>& new_paths, const Strings& units);
Json describe_installation_files(const Json& entries);
void validate_npm_tree(const Json& previous_inventory, bool allow_legacy);
void journal(const fs::path& folder, std::string_view phase, const Json& fields);
Json snapshot_files(const fs::path& folder, const Strings& paths, bool require_installation,
                    const InterruptionCheck& check = {});
void restore_files(const fs::path& folder, const fs::path& archive, const std::string& expected, const Strings& paths);
void remove_managed_units(const Strings& units, const Json& indexed, const Strings& target_units,
                          const std::function<fs::path(const Json&)>& verify,
                          const std::function<void(const Strings&)>& disable);
fs::path verify_managed_file(const Json& entry);

class Database {
public:
    virtual ~Database() = default;
    virtual Json info() = 0;
    virtual std::set<std::string> schemas() = 0;
    virtual void idle() = 0;
    virtual void drop(const std::string& name) = 0;
    virtual void create(const std::string& name) = 0;
    virtual void restore(const fs::path& path, const std::string& checksum, const std::string& name = {}) = 0;
    virtual std::string dump(const std::string& name, const fs::path& path, std::string_view kind = "full") = 0;
    virtual Json tables(const std::string& name) = 0;
    virtual Json rows(const std::string& sql, const std::string& name) = 0;
    virtual Strings sql(const std::string& sql, const std::string& name) = 0;
};

void assert_scratch(Database& source, Database& scratch, const std::string& name, bool empty);
std::string normalized_schema(const fs::path& path);
void check_tables(const Json& tables);
Json capture_grants(Database& database, const std::string& name, const std::string& id, const std::string& hub_user);
void restore_grants(Database& database, const Json& saved);

struct RebuiltDatabase {
    fs::path prepared;
    std::string prepared_hash;
    std::string data_hash;
};

RebuiltDatabase rebuild_database(Database& source, Database& scratch, const std::string& name,
                                 const fs::path& folder, const std::function<void()>& migrate,
                                 const fs::path& original, const std::string& original_hash);

} // namespace dc24h::upgrade
