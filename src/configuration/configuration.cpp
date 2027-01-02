#include "internal.hpp"

namespace dc24h::configuration {
using namespace detail;

namespace {
struct ListenerAddress {
    int family;
    std::uint16_t port;
    std::array<unsigned char, 16> bytes{};

    [[nodiscard]] bool wildcard() const noexcept { return bytes == decltype(bytes){}; }
};

void validate_endpoints(const std::vector<network::Endpoint>& list, std::vector<ListenerAddress>& seen) {
    for (const auto& endpoint : list) {
        const bool ipv6 = endpoint.address.find(':') != std::string::npos;
        (void)network::parse_endpoint((ipv6 ? "[" + endpoint.address + "]" : endpoint.address)
                                     + ":" + std::to_string(endpoint.port));
        // Port zero requests independent ephemeral sockets, so it may be repeated.
        if (endpoint.port == 0) { continue; }
        ListenerAddress address{ipv6 ? AF_INET6 : AF_INET, endpoint.port};
        if (::inet_pton(address.family, endpoint.address.c_str(), address.bytes.data()) != 1) {
            throw std::invalid_argument("Invalid listener address");
        }
        for (const auto& previous : seen) {
            // Hub IPv6 sockets are IPv6-only, even for the wildcard.
            if (previous.family != address.family || previous.port != address.port) { continue; }
            if (previous.bytes == address.bytes) { throw std::invalid_argument("Duplicate listener endpoint"); }
            if (previous.wildcard() || address.wildcard()) {
                throw std::invalid_argument("Wildcard listener overlaps another endpoint");
            }
        }
        seen.push_back(address);
    }
}
} // namespace

void validate(const Settings& settings) {
#ifdef _WIN32
    if (settings.database.enabled && (settings.database.host != "127.0.0.1" || !settings.database.socket.empty())) {
        throw std::invalid_argument("Windows database settings require local TCP on 127.0.0.1");
    }
    if (settings.api.enabled && (settings.api.token_file.empty() || !settings.api.socket_path.empty() ||
        settings.api.max_connections != api::Options{}.max_connections ||
        settings.api.request_timeout != api::Options{}.request_timeout)) {
        throw std::invalid_argument("Windows status uses a named pipe with a token file and default API limits");
    }
    reject_alias(settings.api.token_file, {settings.source_file, settings.network.tls_certificate,
        settings.network.tls_private_key, settings.database.password_file},
        "Windows service tokens require distinct paths");
#else
    api::validate(settings.api);
#endif
    database::validate(settings.database);
    const auto& net = settings.network;
    if (!hub::valid_profile(settings.hub_profile)) { throw std::invalid_argument("Invalid hub profile"); }
    if (!settings.hub_name_file.empty() && !settings.hub_profile_file.empty()) {
        throw std::invalid_argument("Configure only one hub profile file");
    }
    const auto& profile_file = hub_profile_path(settings);
    reject_alias(profile_file, {settings.source_file, net.tls_certificate, net.tls_private_key,
        settings.database.password_file, settings.database.socket, settings.api.token_file,
        settings.api.socket_path, settings.authentication.key_file, settings.webadmin_auth.token_file,
        settings.webadmin_auth.socket_path}, "Hub profile must use a separate file");
    hublist::validate(settings.hublist);
    if (settings.hublist_file.empty() && settings.hub_profile.failover_addresses.contains_endpoint(settings.hublist.address)) {
        throw std::invalid_argument("Failover addresses include the primary hub endpoint");
    }
    reject_alias(settings.hublist_file, {settings.source_file, profile_file, net.tls_certificate,
        net.tls_private_key, settings.database.password_file, settings.database.socket, settings.api.token_file,
        settings.api.socket_path, settings.authentication.key_file, settings.webadmin_auth.token_file,
        settings.webadmin_auth.socket_path}, "Hublist settings must use a separate file");
    reject_alias(settings.motd_file, {settings.source_file, profile_file, settings.hublist_file,
        net.tls_certificate, net.tls_private_key, settings.database.password_file, settings.database.socket,
        settings.api.token_file, settings.api.socket_path, settings.authentication.key_file,
        settings.webadmin_auth.token_file, settings.webadmin_auth.socket_path}, "MOTD must use a separate public file");
    if (settings.authentication.max_accounts == 0 || settings.authentication.max_accounts > 4096) {
        throw std::invalid_argument("Invalid ADC authentication configuration");
    }
    if (settings.authentication.enabled && (!settings.database.enabled || settings.authentication.key_file.empty() ||
        settings.authentication.max_accounts == 0 || settings.authentication.max_accounts > 4096 ||
        (settings.authentication.require_tls && net.tls_listeners.empty()))) {
        throw std::invalid_argument("ADC authentication requires database, private key and compatible listeners");
    }
    if (!settings.authentication.key_file.empty()) {
        reject_alias(settings.authentication.key_file, {settings.database.password_file, settings.api.token_file,
            settings.source_file, net.tls_private_key, net.tls_certificate}, "ADC authentication key must use a separate private file");
    }
    security::validate(net.security);
    security::validate(net.authentication_limits);
    security::validate(net.roles);
    users::validate(net.users);
    if (!adc::valid_client_output_bytes(net.output_per_client_bytes)) {
        throw std::invalid_argument("Invalid [network] output_per_client_bytes");
    }
    chat::validate_settings(net.chat);
    for (const auto* value : {&settings.database.host, &settings.database.user, &net.tls_reload_hostname}) {
        if (!text::valid_configuration_text(*value, text::ConfigurationText::technical)) {
            throw std::invalid_argument("Invalid formatting characters in configuration value");
        }
    }
    if (!settings.hub_language_directory.empty()) { path_text(settings.hub_language_directory); }
    search::validate_security(net.search);
    transfers::validate_limits(net.transfers.flood);
    const auto count = net.listeners.size() + net.tls_listeners.size();
    if (count == 0 || count > 16 || net.max_connections == 0 || net.max_connections > 65535 ||
        net.idle_timeout < std::chrono::seconds::zero() || net.idle_timeout > network::max_idle_timeout) {
        throw std::invalid_argument("Invalid listener or connection limits");
    }
    const bool tls = !net.tls_listeners.empty();
    if (tls != (!net.tls_certificate.empty() && !net.tls_private_key.empty()) ||
        (!tls && (!net.tls_certificate.empty() || !net.tls_private_key.empty()))) {
        throw std::invalid_argument("ADCS requires listeners, a certificate and a private key");
    }
    std::vector<ListenerAddress> endpoints;
    validate_endpoints(net.listeners, endpoints);
    validate_endpoints(net.tls_listeners, endpoints);
    reject_alias(settings.api.socket_path, {settings.source_file, net.tls_certificate, net.tls_private_key,
        settings.database.password_file, settings.database.socket, settings.api.token_file, settings.authentication.key_file,
        settings.webadmin_auth.token_file}, "API socket cannot target configuration or credential files");
    const auto& log = settings.logging;
    if (log.level != logging::Level::info && log.level != logging::Level::warning && log.level != logging::Level::error && log.level != logging::Level::off) {
        throw std::invalid_argument("Invalid log level");
    }
    if (log.language != i18n::Language::us && log.language != i18n::Language::pl) {
        throw std::invalid_argument("Unknown language (use us or pl)");
    }
    validate_file_destinations(settings);
}

logging::Options logging_options(const Settings& settings) {
    auto options = settings.logging;
    if (options.file_path.empty() && options.connection_json_path.empty()) { return options; }
    options.configuration_identity = settings.source_identity;
    options.protected_paths = editor_paths(settings);
    for (const auto path : configuration_paths(settings)) {
        if (!path.empty()) { options.protected_paths.emplace_back(path); }
    }
    return options;
}

api::ConfigurationSnapshot public_settings(const Settings& settings, bool maintenance) {
    validate(settings);
    if (maintenance && settings.authentication.enabled) { throw std::invalid_argument("Invalid ADC authentication configuration"); }
    const auto timeouts=database::effective_timeouts(settings.database);
    api::ConfigurationSnapshot out;
    out.maintenance=maintenance;out.database_enabled=settings.database.enabled;
    out.database_transport = settings.database.host.empty()
        ? api::DatabaseTransport::unix_socket : api::DatabaseTransport::tcp;
    out.timeout_seconds=settings.database.timeout;out.connect_timeout_seconds=timeouts.connect;
    out.read_timeout_seconds=timeouts.read;out.write_timeout_seconds=timeouts.write;
    out.authentication_enabled=settings.authentication.enabled;out.require_tls=settings.authentication.require_tls;
    out.max_accounts=settings.authentication.max_accounts;out.attempts=settings.network.authentication_limits;
    out.login=settings.network.security;out.roles=settings.network.roles;return out;
}

Settings load_file(const std::string& filename) {
    return load_ini(filename, false).settings;
}

} // namespace dc24h::configuration
