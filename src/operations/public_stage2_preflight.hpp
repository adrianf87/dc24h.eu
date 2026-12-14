#pragma once

#include <array>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

namespace dc24h::stage2 {

using Json = nlohmann::json;

inline constexpr std::array services{"dc24h.service", "dc24h-twilight.service"};
inline constexpr std::array hub_processes{"dc24h", "dc24h-twilight"};
inline constexpr std::array stable_paths{
    "/etc/dc24h", "/var/lib/dc24h", "/run/dc24h", "/var/log/dc24h",
    "/opt/dc24h/webadmin", "/usr/local/share/dc24h/webadmin", "/usr/local/bin/dc24h", "/usr/local/bin/dc24h-twilight",
};
inline constexpr std::array required_tools{"git", "cmake", "c++", "systemctl", "systemd-run", "dpkg", "dpkg-deb"};

Json assess(Json report);
Json path_metadata(const std::filesystem::path& path);
Json network_summary(std::optional<std::string_view> output);
bool template_contract(const std::filesystem::path& source);
Json inventory(const std::filesystem::path& source, const std::string& expected);

} // namespace dc24h::stage2
