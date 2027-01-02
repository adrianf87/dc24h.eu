#pragma once

#include "dc24h/configuration/configuration.hpp"
#include "dc24h/text/configuration_text.hpp"

#include "dc24h/platform/inet.hpp"

#ifndef _WIN32
#include "dc24h/storage/file.hpp"
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#include <openssl/crypto.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#endif

#include <algorithm>
#include <array>
#include <ranges>
#include <cerrno>
#include <charconv>
#include <climits>
#include <filesystem>
#include <initializer_list>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_set>

namespace dc24h::configuration::detail {

namespace fs = std::filesystem;
inline constexpr std::size_t max_file_bytes = text::max_configuration_file_bytes;
inline constexpr std::size_t max_ini_line_bytes = 4096;

inline fs::path file_path(std::string_view value) {
#ifdef _WIN32
    return fs::path(std::u8string(value.begin(), value.end()));
#else
    return fs::path(value);
#endif
}

inline std::string path_text_utf8(const fs::path& path) {
#ifdef _WIN32
    const auto value = path.u8string();
    return {reinterpret_cast<const char*>(value.data()), value.size()};
#else
    return path.string();
#endif
}

struct ListenerList {
    bool seen{false};
    bool disabled{false};
    void add(Settings& settings, std::vector<network::Endpoint>& listeners, std::string_view value) {
        if (settings.implicit_plain_listener) {
            settings.network.listeners.clear();
            settings.implicit_plain_listener = false;
        }
        if (!seen) { listeners.clear(); seen = true; }
        if (value == "none") {
            if (!listeners.empty() || disabled) {
                throw std::invalid_argument("none cannot be combined with listener addresses");
            }
            disabled = true;
        } else {
            if (disabled || listeners.size() == 16) { throw std::invalid_argument("Invalid listener list"); }
            listeners.push_back(network::parse_endpoint(value));
        }
    }
};

std::string trim(std::string_view value);
unsigned int bounded_number(std::string_view value, unsigned int minimum, unsigned int maximum);
unsigned int positive_number(std::string_view value, unsigned int maximum);
std::chrono::seconds idle_timeout(std::string_view value);
logging::Level level(std::string_view value);
bool connection_logging(std::string_view value);
void read_security_setting(security::Limits& limits, std::string_view key, std::string_view value);
bool transfer_switch(std::string_view value);
bool send_user_info_value(std::string_view value);

void path_text(std::string_view value);
void file_path_text(std::string_view value);
std::string resolve_path(std::string_view value, const fs::path& base);
std::string resolve_file_path(std::string_view value, const fs::path& base);
void reject_alias(std::string_view target, std::initializer_list<std::string_view> paths, const char* message);
std::string lock_name(const fs::path& path);
const std::string& hub_profile_path(const Settings& settings);
std::array<std::string_view, 13> configuration_paths(const Settings& settings);
std::vector<std::string> editor_paths(const Settings& settings);
void validate_file_destinations(const Settings& settings);

#ifndef _WIN32
bool unchanged(const struct stat& a, const struct stat& b) noexcept;
std::string read_fd(int fd);
#endif
std::string read_file(const std::string& filename, bool allow_missing = false);
void persist_live_file(const std::string& filename, std::string_view bytes, std::string_view expected);
fs::path resolved_ini_path(const std::string& filename);
hub::MessageActionSource load_message_action(hub::MessageAction rule, const std::string& profile_file, bool required);
std::string read_motd(const std::string& filename);

Settings parse_file_data(const fs::path& path, const std::string& data, bool hublist_only = false);
struct LoadedIni {
    Settings settings;
    std::string file_bytes;
};
LoadedIni load_ini(const std::string& filename, bool hublist_only);
std::shared_ptr<const hub::LanguagePack> load_hub_language(const std::string& directory, std::string_view code);
struct LoadedProfile {
    hub::Profile profile;
    std::string file_bytes;
};
LoadedProfile load_initial_profile(const Settings& settings, std::string_view default_language);

} // namespace dc24h::configuration::detail
