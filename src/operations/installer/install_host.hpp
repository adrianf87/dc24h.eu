#pragma once

#include "dc24h/storage/file.hpp"
#include "upgrade.hpp"

#include <chrono>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace dc24h::installer {

namespace fs = std::filesystem;
using upgrade::Json;
using upgrade::Strings;
using upgrade::require;

inline const fs::path config_directory("/etc/dc24h");
inline const fs::path installer_record = config_directory / "installer.json";
inline const fs::path backup_directory("/var/backups/dc24h");
inline const fs::path systemd_directory("/etc/systemd/system");
inline const fs::path apache_site("/etc/apache2/sites-available/dc24h-stage4-webadmin.conf");
inline const fs::path apache_enabled("/etc/apache2/sites-enabled/dc24h-stage4-webadmin.conf");
inline const fs::path bullseye_build_prefix("/opt/dc24h-bullseye");
inline constexpr auto stage4_bootstrap = "/usr/local/sbin/dc24h-stage4-init";

std::string_view trim(std::string_view value);
std::string lowercase(std::string value);
std::string read_file(const fs::path& path);
Json read_json(std::string_view contents);
std::optional<std::string> read_owned(const fs::path& path, mode_t mode = 0600, uid_t uid = 0, gid_t gid = 0);
void publish(const fs::path& path, std::string_view contents, mode_t mode = 0600, uid_t uid = 0,
             gid_t gid = 0, bool replace = false);
void ensure_directory(const fs::path& path, mode_t mode, uid_t uid = 0, gid_t gid = 0);
bool exists_entry(const fs::path& path);
void sync_directory(const fs::path& path);
void ensure_backup_directory();
fs::path make_private_directory(const fs::path& parent, std::string_view prefix);
std::string private_token();
std::string utc_timestamp(const char* format);

class WorkDirectory {
public:
    WorkDirectory(const fs::path& parent, std::string_view prefix);
    ~WorkDirectory();
    WorkDirectory(const WorkDirectory&) = delete;
    WorkDirectory& operator=(const WorkDirectory&) = delete;
    const fs::path path;
};

class InstallLock {
public:
    InstallLock();
private:
    storage::FileDescriptor descriptor_;
};

struct CommandOptions {
    bool capture = false;
    bool quiet = false;
    bool interruptible = true;
    std::string_view input;
    fs::path cwd;
    std::optional<mode_t> umask;
    std::chrono::seconds timeout{};
    std::string path = "/usr/sbin:/usr/bin:/sbin:/bin";
};

struct CommandResult {
    int status;
    std::string output;
};

CommandResult execute_command(Strings args, const CommandOptions& options);
std::string run(Strings args, const CommandOptions& options = {});
std::string capture(Strings args);
bool has_tool(std::string_view name);
void handle_install_signals();
void check_interrupted();
void recover_from_interrupt();

void require_install_host(std::string_view root_message);
bool bullseye_host();
bool package_installed(const std::string& package);
Strings missing_packages(std::optional<bool> auto_install);
void install_packages(const Strings& packages);
void validate_node(const fs::path& node_directory);
bool node_directory_valid(std::string_view path);
std::string default_node_dir();
std::string detected_cpus();

std::string ask(std::string_view label, const std::function<bool(std::string_view)>& valid,
                std::optional<std::string> fallback = std::nullopt);
bool confirm(std::string_view label, bool fallback = false);
std::pair<uid_t, gid_t> hub_identity();

} // namespace dc24h::installer
