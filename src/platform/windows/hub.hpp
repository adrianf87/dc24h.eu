#pragma once

#include "dc24h/adc/login.hpp"
#include "dc24h/api/configuration.hpp"
#include "dc24h/database/database.hpp"
#include "dc24h/logging/logger.hpp"
#include "dc24h/network/tcp_server.hpp"
#include "dc24h/security/limits.hpp"

#include <functional>
#include <filesystem>
#include <mutex>
#include <stop_token>
#include <thread>

namespace dc24h::windows {
struct Settings {
    std::vector<network::Endpoint> adc_listeners{{"127.0.0.1", 1511}}, adcs_listeners;
    std::chrono::seconds idle_timeout{network::default_idle_timeout};
    std::string certificate, private_key, api_token, account_key, gateway_token;
    std::filesystem::path maxmind_directory;
    database::Options database;
    adc::LoginLimits login;
    security::Limits limits;
    logging::Options logging;
    api::ConfigurationSnapshot configuration;
};

struct Status {
    std::mutex mutex;
    std::string json;
    users::PresenceDirectory users;
    hublist::Statistics hublist_statistics;
    bool ready{};
    // Set before start_api() so the pipe worker can use it without the snapshot lock.
    std::function<bool()> reload_tls;
    std::function<std::string()> maxmind_status;
};

enum class ApiOperation { status, users, ready, reload_tls, maxmind_status };

Settings load_settings(const std::string& path);
// There is one owner of the protocol state, including all ADC and TLS completions.
void run(const Settings& settings, logging::Logger& logger, std::stop_token stop, void (*ready)());
std::jthread start_api(const std::string& path, Status& status);
std::jthread start_gateway_monitoring(const std::string& path, Status& status);
std::string call_api(const std::string& path, ApiOperation route);
std::string call_gateway_api(const std::string& path, ApiOperation route);
std::string read_status(const std::string& path);
} // namespace dc24h::windows
