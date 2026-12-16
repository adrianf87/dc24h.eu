#include "internal.hpp"

#include <grp.h>
#include <openssl/sha.h>
#include <pwd.h>

namespace dc24h::upgrade {
using namespace upgrade_detail;

namespace {
constexpr std::array code_roots{
    "/opt/dc24h/bin", "/opt/dc24h/scripts", "/opt/dc24h/database/stage4",
    "/opt/dc24h/webadmin/dist", "/usr/local/share/dc24h/stage4"};
constexpr auto npm_root = "/opt/dc24h/webadmin/node_modules";

bool true_flag(const Json& value) {
    if (value.is_boolean()) {
        return value.get<bool>();
    }
    require(value.is_number_integer() && (value == 0 || value == 1), "Invalid inventory secrecy flag");
    return value == 1;
}
} // namespace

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

namespace {
std::string mode_string(mode_t mode) {
    std::ostringstream result;
    result << std::oct << std::setfill('0') << std::setw(4) << (mode & 07777U);
    return result.str();
}

std::string npm_link_digest(const fs::path& path) {
    const auto target = fs::read_symlink(path);
    const auto resolved = fs::canonical(path);
    require(!target.is_absolute() && resolved != npm_root && inside(resolved, npm_root),
            "Unsafe npm dependency symlink: " + path.string());
    std::array<unsigned char, SHA256_DIGEST_LENGTH> hash{};
    const auto& text = target.native();
    require(::SHA256(reinterpret_cast<const unsigned char*>(text.data()), text.size(), hash.data()) != nullptr,
            "Cannot hash npm dependency symlink");
    std::ostringstream result;
    result << std::hex << std::setfill('0');
    for (const auto byte : hash) {
        result << std::setw(2) << static_cast<unsigned>(byte);
    }
    return result.str();
}
} // namespace

Json describe_installation_files(const Json& entries) {
    require(entries.is_array(), "Expected an installed file list");
    Json files = Json::array();
    std::set<std::string> seen;
    for (const auto& entry : entries) {
        const auto value = entry.at("installed_path").get<std::string>();
        const fs::path path(value);
        struct stat info{};
        require(seen.insert(value).second && ::lstat(path.c_str(), &info) == 0,
                "Missing or duplicate required installed file: " + value);
        const auto source = entry.value("source_path", Json(nullptr));
        const auto secret = true_flag(entry.value("is_secret", Json(false)));
        const bool npm_link = S_ISLNK(info.st_mode) && source == "generated:npm-ci-link" &&
            path != npm_root && inside_lexically(value, npm_root);
        require(S_ISREG(info.st_mode) || npm_link, "Expected regular installed file: " + value);
        Json hash;
        if (npm_link) {
            hash = npm_link_digest(path);
        } else if (!secret) {
            hash = digest(path);
        }
        const auto* user = ::getpwuid(info.st_uid);
        const std::string owner_user = user ? user->pw_name : std::to_string(info.st_uid);
        const auto* group = ::getgrgid(info.st_gid);
        const std::string owner_group = group ? group->gr_name : std::to_string(info.st_gid);
        files.push_back({{"component", entry.at("component")}, {"installed_path", value},
            {"source_path", source}, {"sha256", hash}, {"file_size", info.st_size},
            {"file_mode", mode_string(info.st_mode)}, {"owner_user", owner_user}, {"owner_group", owner_group},
            {"is_secret", secret}});
    }
    return files;
}

void validate_npm_tree(const Json& previous_inventory, bool allow_legacy) {
    const auto root = canonical_path(npm_root);
    check_parents(root, false);
    require(fs::is_directory(root), "npm dependency tree missing");
    std::map<std::string, const Json*> previous;
    for (const auto& entry : previous_inventory) {
        const auto value = entry.at("installed_path").get<std::string>();
        if (inside_lexically(value, root)) {
            require(previous.emplace(value, &entry).second, "Duplicate npm inventory path");
        }
    }
    std::set<std::string> paths;
    for (const auto& [path, entry] : previous) {
        (void)entry;
        paths.insert(path);
    }

    std::set<std::string> observed;
    for (const auto& item : fs::recursive_directory_iterator(root)) {
        const auto type = item.symlink_status().type();
        const auto& path = item.path();
        const auto value = path.string();
        if (type == fs::file_type::directory) {
            check_parents(path / ".", false);
            continue;
        }
        observed.insert(value);
        const bool is_link = type == fs::file_type::symlink;
        (void)canonical_path(value, is_link);
        check_parents(path, false);
        struct stat info{};
        require(::lstat(path.c_str(), &info) == 0 && info.st_uid == 0, "Unexpected npm file owner: " + value);
        const auto found = previous.find(value);
        if (is_link) {
            const auto hash = npm_link_digest(path);
            if (found != previous.end()) {
                const auto& entry = *found->second;
                require(entry.at("source_path") == "generated:npm-ci-link" && entry.at("sha256") == hash &&
                        entry.at("file_size") == info.st_size, "Locally modified npm symlink: " + value);
            }
        } else {
            require(S_ISREG(info.st_mode) && info.st_nlink == 1, "Unexpected npm file: " + value);
            if (found != previous.end()) {
                (void)verify_managed_file(*found->second);
            }
        }
    }
    require(std::ranges::includes(observed, paths), "Previous npm inventory contains missing files");
    require(paths == observed || (allow_legacy && paths == std::set{(root / ".package-lock.json").string()}),
            "Incomplete npm inventory; legacy lockfile-only upgrade requires explicit acknowledgement");
}

} // namespace dc24h::upgrade
