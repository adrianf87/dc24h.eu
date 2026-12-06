#pragma once

#include "dc24h/api/server.hpp"

#include <array>
#include <cstdint>
#include <stop_token>
#include <string_view>

namespace dc24h::admin { struct HubCommandJob; }
namespace dc24h::accounts { class AccountId; }
namespace dc24h::configuration { class Hublist; class HubProfile; }
namespace dc24h::database { class Connection; }

namespace dc24h::api {
inline constexpr std::string_view webadmin_host_path = "/api/v1/internal/webadmin";
inline constexpr std::string_view tls_renewal_setting = "tls.renewal";
inline constexpr std::string_view session_idle_setting = "webadmin.session_idle_timeout";
inline constexpr std::string_view hub_language_setting = "hub.language";
inline constexpr std::uint64_t max_session_idle_seconds = 43'200;
inline constexpr std::array<std::string_view, 2> certificate_settings{"certificates.hub", "certificates.webadmin"};

[[nodiscard]] bool active_hub_owner(database::Connection& connection, accounts::AccountId account);
void set_hub_language(database::Connection& connection, std::uint64_t actor, configuration::HubProfile& profile,
    std::string_view code, std::string_view expected = {});
[[nodiscard]] std::string webadmin_reply(const admin::HubCommandJob& job, database::Connection& connection,
    configuration::HubProfile& profile, configuration::Hublist& hublist,
    const Options& account_api, std::stop_token stop);
[[nodiscard]] std::string hublist_reply(const admin::HubCommandJob& job, database::Connection& connection,
    configuration::Hublist& hublist);
}
