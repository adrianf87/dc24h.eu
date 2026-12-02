#pragma once

#include "dc24h/api/server.hpp"

#include <array>
#include <stop_token>
#include <string_view>

namespace dc24h::admin { class LiveWebAdmin; }
namespace dc24h::accounts { class AccountId; }
namespace dc24h::configuration { class Hublist; class HubProfile; }
namespace dc24h::database { class Connection; struct Options; }

namespace dc24h::api {
inline constexpr std::string_view webadmin_host_path = "/api/v1/internal/webadmin";
inline constexpr std::string_view tls_renewal_setting = "tls.renewal";
inline constexpr std::array<std::string_view, 2> certificate_settings{"certificates.hub", "certificates.webadmin"};

[[nodiscard]] bool active_webadmin_owner(database::Connection& connection, accounts::AccountId account);
void serve_webadmin_commands(std::stop_token stop, admin::LiveWebAdmin& queue,
    configuration::HubProfile& profile, configuration::Hublist& hublist,
    const database::Options& database, const Options& account_api);
}
