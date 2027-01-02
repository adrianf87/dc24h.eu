#pragma once
#include "dc24h/api/server.hpp"
#include "dc24h/database/database.hpp"
#include <memory>
namespace dc24h::configuration { class Hublist; class HubProfile; class Review; }
namespace dc24h::hublist { struct RegistrationStatus; }
namespace dc24h::adc { class LoginHub; }
namespace dc24h::api {
#ifdef _WIN32
using LocalHostAdministration = std::function<std::string(const Request&, std::uint64_t, accounts::Role)>;
[[nodiscard]] AccountHandler account_handler(database::Options options,
    security::RolePolicy roles, LocalHostAdministration host);
#else
// Only for the separate, non-serving maintenance executable. Each call owns
// its SQL connection on the API worker; no password/SQL is logged or replayed.
[[nodiscard]] AccountHandler account_handler(database::Options options,
    std::shared_ptr<const configuration::Review> configuration_review = {}, security::RolePolicy roles = {});
#endif
// For the serving hub's PRIVATE AF_UNIX API only: password proof and grant
// discovery. No account writes, management actions, role changes or public
// network listeners. All other account routes are unconditionally denied.
[[nodiscard]] AccountHandler public_account_access_handler(database::Options options, security::RolePolicy roles = {});
// The callback either runs on the reactor before returning, or is canceled.
using LiveHubCall = std::function<bool(std::function<void(adc::LoginHub&)>)>;
using LiveModerator = LiveHubCall;
[[nodiscard]] AccountHandler stage4_kick_handler(database::Options options, std::string instance,
    LiveModerator live, std::function<bool()> degraded);
[[nodiscard]] AccountHandler hub_profile_handler(std::shared_ptr<configuration::HubProfile> profile, database::Options options,
    LiveHubCall live = {});
using RegistrationStatusProvider = std::function<std::shared_ptr<const hublist::RegistrationStatus>()>;
[[nodiscard]] AccountHandler hublist_handler(std::shared_ptr<configuration::Hublist> config,
    database::Options options, RegistrationStatusProvider status);
// Scoped password operations for the dedicated Stage IV process.
[[nodiscard]] AccountHandler stage4_account_handler(database::Options options, security::RolePolicy roles = {});
#ifdef _WIN32
[[nodiscard]] AccountHandler stage4_adc_owner_host_handler(database::Options options);
#endif
}
