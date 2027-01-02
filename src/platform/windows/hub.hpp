#pragma once

#include "dc24h/adc/login.hpp"
#include "dc24h/api/configuration.hpp"
#include "dc24h/configuration/configuration.hpp"
#include "dc24h/configuration/hub_profile.hpp"
#include "dc24h/configuration/hublist.hpp"
#include "dc24h/database/database.hpp"
#include "dc24h/logging/logger.hpp"
#include "dc24h/network/tcp_server.hpp"
#include "dc24h/security/limits.hpp"

#include <functional>
#include <filesystem>
#include <mutex>
#include <stop_token>
#include <thread>

namespace dc24h::api { struct Snapshot; }

namespace dc24h::windows {
struct Settings {
    std::vector<network::Endpoint> adc_listeners{{"127.0.0.1", 1511}}, adcs_listeners;
    std::chrono::seconds idle_timeout{network::default_idle_timeout};
    std::string certificate, private_key, api_token, account_key, gateway_token, live_token, remote_token;
    std::string tls_reload_hostname;
    bool implicit_listener{true};
    std::filesystem::path maxmind_directory;
    database::Options database;
    std::optional<std::chrono::system_clock::time_point> database_checked_at;
    adc::LoginLimits login;
    std::shared_ptr<const configuration::Settings> protocol_configuration;
    std::shared_ptr<configuration::HubProfile> editable_profile;
    std::shared_ptr<configuration::Hublist> editable_hublist;
    bool live_same_user{};
    security::Limits limits;
    logging::Options logging;
    api::ConfigurationSnapshot configuration;
};

struct Status {
    std::mutex mutex;
    std::shared_ptr<const api::Snapshot> snapshot;
    users::PresenceDirectory users;
    std::string moderation_instance;
    hublist::Statistics hublist_statistics;
    std::shared_ptr<const hublist::Settings> sampled_hublist;
    bool ready{}, ban_degraded{};
    // Set before start_api() so the pipe worker can use it without the snapshot lock.
    std::string instance_id;
    std::shared_ptr<const configuration::HubProfile> profile;
    std::function<bool()> reload_tls;
    std::function<std::string()> maxmind_status;
};

enum class ApiOperation { status, users, ready, reload_tls, maxmind_status };

struct RestartAudit {
    database::Options database;
    std::uint64_t actor{}, event{};
};

struct RestartRequest {
    Settings settings;
    RestartAudit audit;
    std::shared_ptr<const network::LiveSettings> fallback_preferences;
};

using ReadSettings = std::function<Settings()>;

Settings load_settings(const std::string& path, std::vector<std::string> arguments = {}, bool environment = false);
// There is one owner of the protocol state, including all ADC and TLS completions.
std::optional<RestartRequest> run(const Settings& settings, logging::Logger& logger, std::stop_token stop,
    const std::function<void()>& ready, const ReadSettings& read_settings);
std::jthread start_api(const std::string& path, Status& status);
std::jthread start_gateway_monitoring(const std::string& path, Status& status);
std::jthread start_remote_monitoring(const std::string& path, Status& status);
std::string call_api(const std::string& path, ApiOperation route);
std::string call_gateway_api(const std::string& path, ApiOperation route);
std::string call_remote_api(const std::string& path, ApiOperation route);
std::string read_status(const std::string& path);
} // namespace dc24h::windows
