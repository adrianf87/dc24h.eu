#include "release.hpp"

#include "../command.hpp"
#include "dc24h/storage/file.hpp"
#include "upgrade.hpp"

#include <algorithm>
#include <cerrno>
#include <fcntl.h>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <regex>
#include <set>
#include <sstream>

namespace dc24h::installer {
namespace {
namespace fs = std::filesystem;
using nlohmann::json;
using storage::FileDescriptor;
using upgrade::require;

std::string read(const fs::path& path) {
    std::ifstream input(path, std::ios::binary);
    require(input.good(), "Cannot read release file: " + path.string());
    std::string result{std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
    require(!input.bad(), "Cannot read release file: " + path.string());
    return result;
}

std::string match(const std::string& text, const std::regex& declaration) {
    std::smatch parsed;
    require(std::regex_search(text, parsed, declaration),
            "Cannot determine hub or WebAdmin release version from source tree.");
    return parsed[1].str();
}

bool valid_version(const json& version) {
    static const std::regex syntax("[0-9][0-9A-Za-z.+-]{1,63}");
    return version.is_string() && std::regex_match(version.get_ref<const std::string&>(), syntax);
}

fs::path manifest_path(const fs::path& source, const std::string& version) {
    require(valid_version(version), "Invalid release version");
    return source / "config/upgrades" / (version + ".json");
}

std::vector<fs::path> sql_files(const fs::path& directory) {
    std::vector<fs::path> result;
    for (const auto& entry : fs::directory_iterator(directory)) {
        if (entry.path().extension() == ".sql") {
            result.push_back(entry.path());
        }
    }
    std::ranges::sort(result);
    return result;
}

void write_all(int fd, std::string_view contents) {
    while (!contents.empty()) {
        const auto count = ::write(fd, contents.data(), contents.size());
        if (count < 0 && errno == EINTR) {
            continue;
        }
        require(count > 0, "Cannot write upgrade manifest");
        contents.remove_prefix(static_cast<std::size_t>(count));
    }
}

fs::path write_upgrade_manifest(const fs::path& source, const std::vector<std::string>& previous) {
    const auto version = release_metadata(source).at("hub_version").get<std::string>();
    const auto path = manifest_path(source, version);
    auto info = migration_levels(source);
    info["version"] = version;
    info["files"] = "stage4-install-inventory";
    info["from"] = json::array();
    std::set<std::string> seen;
    for (const auto& candidate : previous) {
        require(valid_version(candidate), "Invalid release version");
        if (seen.insert(candidate).second) {
            info["from"].push_back(candidate);
        }
    }
    fs::create_directories(path.parent_path());
    const auto contents = info.dump(2) + '\n';
    const FileDescriptor output(::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644));
    require(static_cast<bool>(output), "Cannot create upgrade manifest: " + path.string());
    try {
        write_all(output.get(), contents);
        require(::fsync(output.get()) == 0, "Cannot sync upgrade manifest");
    } catch (...) {
        (void)::unlink(path.c_str());
        throw;
    }
    return path;
}

std::string_view trim(std::string_view value) {
    const auto first = value.find_first_not_of(" \t\r\n\v\f");
    return first == value.npos ? std::string_view{} :
        value.substr(first, value.find_last_not_of(" \t\r\n\v\f") - first + 1);
}
} // namespace

json release_metadata(const fs::path& source) {
    static const std::regex hub_version(R"rx(set\(DC24H_VERSION\s+"([^"]+)"\))rx");
    static const std::regex hub_label(R"rx(set\(DC24H_RELEASE_NAME\s+"([^"]+)"\))rx");
    static const std::regex web_version(R"rx(export const WEBADMIN_VERSION\s*=\s*"([^"]+)")rx");
    static const std::regex web_label(R"rx(export const WEBADMIN_RELEASE_NAME\s*=\s*"([^"]+)")rx");
    static const std::regex sha("[0-9a-f]{40}");
    const auto cmake = read(source / "CMakeLists.txt");
    const auto status = read(source / "webadmin/src/lib/status.ts");
    const auto version = match(cmake, hub_version);
    const auto label = match(cmake, hub_label);
    require(version == match(status, web_version) && label == match(status, web_label),
            "Hub and WebAdmin release metadata differ.");
    const auto commit = operations::command({"/usr/bin/git", "-C", source.string(), "rev-parse", "HEAD"});
    const auto name = "dc24h.eu " + label;
    return {{"release_name", name}, {"hub_version", version}, {"webadmin_version", version},
        {"db_schema_version", name}, {"git_commit", commit && std::regex_match(*commit, sha) ? json(*commit) : json(nullptr)}};
}

std::vector<fs::path> stage4_migrations(const fs::path& source) {
    return sql_files(source / "database/stage4");
}

json migration_levels(const fs::path& source) {
    const auto catalog = json::parse(read(source / "database/migrations/manifest.json")).at("migrations");
    require(catalog.is_array() && !catalog.empty(), "Invalid native migration catalog");
    for (std::size_t i = 0; i < catalog.size(); ++i) {
        const auto& version = catalog[i].at("version");
        require(version.is_number_integer() && version == i + 1, "Invalid native migration catalog");
    }
    const auto web = stage4_migrations(source);
    require(!web.empty(), "Invalid WebAdmin migration catalog");
    for (std::size_t i = 0; i < web.size(); ++i) {
        const auto name = web[i].filename().string();
        std::ostringstream version;
        version << std::setfill('0') << std::setw(4) << i + 1;
        require(name.substr(0, name.find('_')) == version.str(), "Invalid WebAdmin migration catalog");
    }
    return {{"hub_migration", catalog.size()}, {"webadmin_migration", web.size()}};
}

json read_upgrade_manifest(const fs::path& source) {
    const auto version = release_metadata(source).at("hub_version").get<std::string>();
    const auto path = manifest_path(source, version);
    require(fs::is_regular_file(path), "Missing upgrade manifest for " + version);
    const auto info = json::parse(read(path));
    const auto catalog = migration_levels(source);
    constexpr auto error = "Upgrade manifest does not match the shipped release";
    require(info.is_object() && info.contains("version") && info.at("version") == version &&
        info.contains("files") && info.at("files") == "stage4-install-inventory" &&
        info.contains("hub_migration") && info.at("hub_migration") == catalog.at("hub_migration") &&
        info.contains("webadmin_migration") && info.at("webadmin_migration") == catalog.at("webadmin_migration") &&
        info.contains("from") && info.at("from").is_array() && !info.at("from").empty(), error);
    std::set<std::string> versions;
    for (const auto& from : info.at("from")) {
        require(valid_version(from) && versions.insert(from.get<std::string>()).second, error);
    }
    return info;
}

void require_upgrade_path(const json& manifest, const json& installed) {
    const auto& previous = manifest.at("from");
    const auto& native = installed.at("native");
    const auto& webadmin = installed.at("webadmin");
    require(std::ranges::find(previous, installed.at("version")) != previous.end() &&
        native.is_number_integer() && native >= 0 && native <= manifest.at("hub_migration") &&
        webadmin.is_number_integer() && webadmin >= 0 && webadmin <= manifest.at("webadmin_migration"),
        "The selected release has no upgrade path from the installed version");
}

fs::path approved_checkout(const fs::path& source) {
    auto path = fs::canonical(source);
    for (auto current = path; !current.empty();) {
        struct stat info{};
        require(::lstat(current.c_str(), &info) == 0 && S_ISDIR(info.st_mode) && info.st_uid == 0 &&
            (info.st_mode & 0022) == 0, "Additional release checkouts require root-owned directories");
        if (current == current.parent_path()) {
            break;
        }
        current = current.parent_path();
    }
    return path;
}

std::string shipped_procedures(const fs::path& directory, const json& ledger) {
    static const std::regex routine(R"(CREATE (?:OR REPLACE )?PROCEDURE (?:IF NOT EXISTS )?([a-z0-9_]+)\()");
    const auto files = sql_files(directory);
    require(ledger.is_array(), "Invalid WebAdmin migration ledger");
    std::map<std::string, std::string> definitions;
    for (std::size_t i = 0; i < ledger.size(); ++i) {
        require(i < files.size() && ledger[i] == json::array({std::to_string(i + 1), upgrade::digest(files[i])}),
                "The installed WebAdmin migration does not match the database ledger");
        const auto body = read(files[i]);
        std::string_view remaining(body);
        for (;;) {
            const auto next = remaining.find("\n@@\n");
            const auto statement = trim(remaining.substr(0, next));
            std::match_results<std::string_view::const_iterator> match;
            if (std::regex_search(statement.begin(), statement.end(), match, routine,
                                  std::regex_constants::match_continuous)) {
                const auto name = match[1].str();
                require(name == "stage4_confirm_registration" || name == "stage4_confirm_owner",
                        "Unknown WebAdmin database procedure");
                definitions[name] = statement;
            }
            if (next == remaining.npos) {
                break;
            }
            remaining.remove_prefix(next + 4);
        }
    }
    require(definitions.size() == 2, "The installed WebAdmin procedures are incomplete");
    std::string result = "DELIMITER //\n";
    for (const auto& [name, definition] : definitions) {
        (void)name;
        require(definition.find("//") == definition.npos, "Unsupported procedure delimiter");
        result += definition.substr(0, definition.find_last_not_of(';') + 1) + "//\n";
    }
    return result + "DELIMITER ;\n";
}

int upgrade_manifest_command(std::span<char*> arguments) {
    constexpr auto usage = "Usage: dc24h-install-support upgrade-manifest --source SOURCE --from-version VERSION [--from-version VERSION ...]";
    if (arguments.size() == 1 && std::string_view(arguments.front()) == "--help") {
        std::cout << usage << '\n';
        return 0;
    }
    fs::path source;
    std::vector<std::string> previous;
    for (std::size_t i = 0; i + 1 < arguments.size(); i += 2) {
        const std::string_view argument(arguments[i]);
        if (argument == "--source" && source.empty()) {
            source = arguments[i + 1];
        } else if (argument == "--from-version") {
            previous.emplace_back(arguments[i + 1]);
        } else {
            throw std::invalid_argument(usage);
        }
    }
    if (arguments.size() % 2 != 0 || source.empty() || previous.empty()) {
        throw std::invalid_argument(usage);
    }
    std::cout << write_upgrade_manifest(fs::canonical(source), previous).string() << '\n';
    return 0;
}
} // namespace dc24h::installer
