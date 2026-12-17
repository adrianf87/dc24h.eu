#pragma once

#include "install_host.hpp"

#include <set>

namespace dc24h::installer {

enum class UpgradeMode { plan, prepare, apply };

struct OfflineUpgrade {
    UpgradeMode mode;
    fs::path config;
    std::string scratch_socket;
    bool confirmed = false;
    bool allow_legacy_inventory = false;
};

struct FileSnapshot {
    fs::path archive;
    std::string hash;
};

std::set<std::string> inventory_paths(const Json& manifest);
Json index_inventory(const Json& inventory);
void verify_destinations(const std::set<std::string>& paths, const Json& indexed);
void remove_retired_files(const Json& planned, const Json& indexed);
FileSnapshot snapshot(const fs::path& folder, const Strings& paths, bool installed = true);
void recovery_journal(const fs::path& folder, std::string_view phase, const Json& fields = Json::object());
void run_offline_upgrade(const fs::path& source, const fs::path& support, const OfflineUpgrade& options);

} // namespace dc24h::installer
