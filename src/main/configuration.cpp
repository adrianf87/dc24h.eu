#include "internal.hpp"

namespace dc24h::main_detail {

void apply_hub_environment(dc24h::configuration::Settings& settings) {
    if (const auto* hostname = std::getenv("DC24H_TLS_RELOAD_HOSTNAME")) {
        settings.network.tls_reload_hostname = hostname;
    }
    const auto* path = std::getenv("DC24H_CONNECTION_LOG");
    const auto* socket = std::getenv("DC24H_WEBADMIN_AUTH_SOCKET");
    const auto* token = std::getenv("DC24H_WEBADMIN_AUTH_TOKEN_FILE");
    if (path) { settings.logging.connection_json_path = path; }
    if (socket) { settings.webadmin_auth.socket_path = socket; }
    if (token) { settings.webadmin_auth.token_file = token; }
    settings.webadmin_auth.enabled = socket && token;
    if (path || socket || token) { dc24h::configuration::validate(settings); }
}

void verify_hub_files(const dc24h::configuration::Settings& settings, std::stop_token shutdown) {
    (void)dc24h::configuration::HubProfile(settings);
    (void)dc24h::configuration::Hublist(settings);
    if (settings.authentication.enabled) {
        (void)dc24h::accounts::AdcSecretKey::load(settings.authentication.key_file);
    }
    if (!settings.network.tls_listeners.empty()) {
        (void)dc24h::adcs::Context(settings.network.tls_certificate, settings.network.tls_private_key,
            settings.network.tls_reload_hostname, shutdown);
    }
}

dc24h::configuration::Settings read_configuration(int argc, char* argv[]) {
    auto settings = dc24h::configuration::parse_arguments(argc, argv).settings;
    apply_hub_environment(settings);
    return settings;
}

} // namespace dc24h::main_detail
