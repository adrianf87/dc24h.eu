#pragma once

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
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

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
std::string request_host_settings(const Options& account_api, accounts::AccountId actor,
    std::string_view key, std::optional<std::string_view> value, std::stop_token stop);
std::string host_values(std::string_view reply);

template<class Change>
void write_hub_setting(database::Connection& connection, std::uint64_t actor, Change change) {
    audit::Repository audit(connection);
    const auto event = audit.begin_configuration("configuration.write", actor, bans::Directory::now());
    try { change(); }
    catch (const configuration::WriteOutcomeUnknown&) { throw; }
    catch (...) {
        audit.finish_configuration(event, actor, false);
        throw;
    }
    try { audit.finish_configuration(event, actor, true); }
    catch (...) { throw configuration::WriteOutcomeUnknown(); }
}

} // namespace dc24h::api::webadmin_detail
