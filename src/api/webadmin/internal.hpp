#pragma once

#include "audit.hpp"
#include "dc24h/api/webadmin.hpp"
#include "dc24h/admin/live_hub_commands.hpp"
#include "dc24h/api/http.hpp"
#include "dc24h/audit/repository.hpp"
#include "dc24h/configuration/configuration.hpp"
#include "dc24h/security/secret_file.hpp"

#include <openssl/crypto.h>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <optional>
#ifndef _WIN32
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#endif

namespace dc24h::api::webadmin_detail {

inline constexpr std::string_view hublist_prefix = "hublist.";
inline constexpr std::string_view users_prefix = "users.";
inline constexpr std::string_view send_user_info = "hub.send_user_info";

bool host_setting(std::string_view key);
std::string_view word(std::string_view& input);
void append_line(std::string& output, std::string_view line);
std::string webadmin_values(const configuration::HubProfile& profile, const configuration::Hublist& hublist,
    std::string_view key);
void edit_hub_settings(configuration::HubProfile& profile, configuration::Hublist& hublist,
    std::string_view key, std::string_view value);
std::string host_values(std::string_view reply);

} // namespace dc24h::api::webadmin_detail
