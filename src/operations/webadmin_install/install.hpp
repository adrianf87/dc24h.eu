#pragma once

#include <filesystem>
#include <initializer_list>
#include <functional>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

namespace dc24h::webadmin_install {

namespace fs = std::filesystem;
using Json = nlohmann::json;

inline constexpr auto manifest = ".dc24h-build.json";
inline constexpr auto retained_inventory = ".dc24h-retained-assets.json";
inline constexpr auto entry_files = {"index.html", "preview.html", "remote.html", "favicon.svg"};

struct Backup {
    fs::path directory;
    Json release;
    std::string order;
    bool operator==(const Backup&) const = default;
};

struct Snapshots {
    std::vector<fs::path> abandoned;
    std::vector<Backup> backups;
};

enum class SyncPoint { staged_file, before_rename, after_rename };
using BeforeSync = std::function<void(SyncPoint)>;

std::string sha256(const fs::path& file);
Json verify_tree(const fs::path& directory, bool installed = false);
Json verify_release(const fs::path& source, std::string_view version);
Snapshots inspect_backups(const fs::path& parent);
void publish(const fs::path& dist, const Json& release, const fs::path& destination,
             const BeforeSync& before_sync = {});

} // namespace dc24h::webadmin_install
