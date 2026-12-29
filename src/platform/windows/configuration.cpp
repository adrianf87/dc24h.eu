#include "hub.hpp"
#include "../../configuration/internal.hpp"
#include "dc24h/configuration/configuration.hpp"
#include "dc24h/platform/inet.hpp"
#include "dc24h/platform/windows.hpp"

#include <algorithm>
#include <filesystem>
#include <nlohmann/json.hpp>
#include <set>

namespace dc24h::windows {
namespace {
using nlohmann::json;

[[noreturn]] void invalid() { throw std::invalid_argument("Invalid Windows hub configuration"); }

void keys(const json& object, std::initializer_list<std::string_view> allowed) {
    if (!object.is_object()) { invalid(); }
    for (const auto& [key, value] : object.items()) {
        if (std::find(allowed.begin(), allowed.end(), key) == allowed.end()) { invalid(); }
    }
}

unsigned short number(const json& object, const char* name, unsigned short fallback) {
    if (!object.contains(name)) { return fallback; }
    const auto& value = object.at(name);
    if (!value.is_number_unsigned() || value > 65535) { invalid(); }
    return value.get<unsigned short>();
}

Settings adapt_ini(configuration::Settings ini);

Settings read_json(const std::string& filename) {
    namespace fs = std::filesystem;
    Settings settings;
    const auto directory = fs::absolute(wide(filename)).parent_path();
    // Reject duplicate keys, including duplicates in the database profile.
    std::vector<std::set<std::string>> names;
    const auto cfg = json::parse(read_file(filename, 65536, false), [&](int, json::parse_event_t event, json& value) {
        if (event == json::parse_event_t::object_start) { names.emplace_back(); }
        if (event == json::parse_event_t::key && !names.back().insert(value.get<std::string>()).second) { invalid(); }
        if (event == json::parse_event_t::object_end) { names.pop_back(); }
        return true;
    });
    keys(cfg, {"address", "adc_port", "adcs_port", "certificate", "private_key", "hub_name", "api_token_file",
               "tls_timeout_seconds", "max_connections", "database", "protocol_file", "gateway_token_file"});
    const auto path = [&](const json& object, const char* name) {
        return object.contains(name) ? utf8((directory / wide(object.at(name).get<std::string>())).native()) : std::string{};
    };
    settings.certificate = path(cfg, "certificate");
    settings.private_key = path(cfg, "private_key");
    settings.api_token = path(cfg, "api_token_file");
    settings.gateway_token = path(cfg, "gateway_token_file");
    settings.maxmind_directory = directory / "maxminddb";
    settings.database.host = "127.0.0.1";
    settings.database.socket.clear();
    if (cfg.contains("database")) {
        const auto& db = cfg.at("database");
        keys(db, {"port", "name", "user", "password_file", "account_key_file"});
        auto& options = settings.database;
        options.enabled = true;
        options.port = number(db, "port", 3306);
        options.name = db.at("name").get<std::string>();
        options.user = db.at("user").get<std::string>();
        options.password_file = path(db, "password_file");
        database::validate(options);
        settings.account_key = path(db, "account_key_file");
    }
    configuration::detail::reject_alias(settings.gateway_token,
        {filename, settings.api_token, settings.certificate, settings.private_key, settings.account_key,
         settings.database.password_file, path(cfg, "protocol_file")},
        "Windows gateway token must have a separate path");

    if (cfg.contains("protocol_file")) {
        for (const auto* key : {"address", "adc_port", "adcs_port", "max_connections", "hub_name", "tls_timeout_seconds"}) {
            if (cfg.contains(key)) { throw std::invalid_argument("Specify protocol settings in protocol_file or JSON"); }
        }
        auto policy = configuration::load_file(path(cfg, "protocol_file"));
        if (policy.api.enabled || !policy.api.token_file.empty() || !policy.api.socket_path.empty() ||
            policy.database.enabled || !policy.database.password_file.empty() ||
            policy.authentication.enabled || !policy.authentication.key_file.empty() ||
            !policy.network.tls_certificate.empty() || !policy.network.tls_private_key.empty()) {
            throw std::invalid_argument("Keep TLS paths, API token and database credentials in dc24h.json");
        }
        policy.api.enabled = !settings.api_token.empty();
        policy.api.token_file = std::move(settings.api_token);
        policy.database = std::move(settings.database);
        policy.authentication.enabled = !settings.account_key.empty();
        policy.authentication.key_file = std::move(settings.account_key);
        policy.network.tls_certificate = std::move(settings.certificate);
        policy.network.tls_private_key = std::move(settings.private_key);
        auto configured = adapt_ini(std::move(policy));
        configured.gateway_token = std::move(settings.gateway_token);
        configured.maxmind_directory = std::move(settings.maxmind_directory);
        configured.logging.protected_paths.push_back(filename);
        if (!configured.gateway_token.empty()) { configured.logging.protected_paths.push_back(configured.gateway_token); }
        return configured;
    }

    const auto address = cfg.value("address", std::string("127.0.0.1"));
    in_addr ipv4{};
    in6_addr ipv6{};
    if (address.find('\0') != std::string::npos ||
        (inet_pton(AF_INET, address.c_str(), &ipv4) != 1 &&
         (inet_pton(AF_INET6, address.c_str(), &ipv6) != 1 || IN6_IS_ADDR_V4MAPPED(&ipv6)))) { invalid(); }
    const auto adc_port = number(cfg, "adc_port", 1511);
    const auto adcs_port = number(cfg, "adcs_port", 0);
    settings.adc_listeners.clear();
    if (adc_port) { settings.adc_listeners.push_back({address, adc_port}); }
    if (adcs_port) { settings.adcs_listeners.push_back({address, adcs_port}); }
    if (adc_port == adcs_port || bool(adcs_port) != !settings.certificate.empty() ||
        bool(adcs_port) != !settings.private_key.empty() || (!settings.account_key.empty() && !adcs_port)) { invalid(); }
    settings.login.connections = number(cfg, "max_connections", 1024);
    if (!settings.login.connections) { invalid(); }
    auto& name = settings.login.hub_profile.name;
    name = cfg.value("hub_name", name);
    if (!text::valid_hub_name(name)) { invalid(); }
    settings.limits.tls_handshake_timeout = std::chrono::seconds(number(cfg, "tls_timeout_seconds", 10));
    security::validate(settings.limits);
    return settings;
}

Settings adapt_ini(configuration::Settings ini) {
    configuration::validate(ini);
    if (!ini.hublist_file.empty()) {
        ini.hublist = configuration::detail::load_ini(ini.hublist_file, true).hublist;
        hublist::validate(ini.hublist);
    }
    Settings settings;
    settings.logging = configuration::logging_options(ini);
    auto& net = ini.network;
    settings.adc_listeners = std::move(net.listeners);
    settings.adcs_listeners = std::move(net.tls_listeners);
    settings.idle_timeout = net.idle_timeout;
    settings.certificate = std::move(net.tls_certificate);
    settings.private_key = std::move(net.tls_private_key);
    if (ini.api.enabled) { settings.api_token = std::move(ini.api.token_file); }
    if (ini.authentication.enabled) { settings.account_key = std::move(ini.authentication.key_file); }
    settings.configuration.max_accounts = ini.authentication.max_accounts;
    settings.configuration.require_tls = ini.authentication.require_tls;
    settings.database = std::move(ini.database);
    settings.limits = net.security;

    auto& login = settings.login;
    login.connections = net.max_connections;
    login.users = net.users;
    login.hub_profile = configuration::detail::load_initial_profile(ini,
        ini.logging.language == i18n::Language::pl ? "pl" : "us");
    login.anti_flood = net.chat.flood;
    login.chat = net.chat.policy;
    login.welcome_text = net.chat.welcome_enabled ? std::optional{std::move(net.chat.welcome_message)} : std::nullopt;
    login.motd_text = net.chat.motd.empty() ? std::nullopt : std::optional{std::move(net.chat.motd)};
    login.search = net.search;
    login.transfers = std::move(net.transfers);
    login.authentication_limits = net.authentication_limits;
    login.roles = net.roles;
    login.hublist = std::make_shared<const hublist::Settings>(std::move(ini.hublist));
    return settings;
}
} // namespace

Settings load_settings(const std::string& filename) {
    Settings settings;
    if (!filename.empty()) {
        const auto extension = std::filesystem::path(wide(filename)).extension();
        const bool ini = CompareStringOrdinal(extension.c_str(), -1, L".ini", -1, TRUE) == CSTR_EQUAL;
        if (ini) {
            settings = adapt_ini(configuration::load_file(filename));
            settings.maxmind_directory = std::filesystem::absolute(wide(filename)).parent_path() / "maxminddb";
        } else {
            settings = read_json(filename);
        }
    }
#ifndef DC24H_WINDOWS_DATABASE
    if (settings.database.enabled) { throw std::runtime_error("This hub was built without MariaDB"); }
#endif
    settings.login.anti_flood = settings.login.anti_flood.value_or(chat::FloodLimits{});
    settings.login.command_bot = true;
    if (!settings.login.hub_profile.user_capacity) { settings.login.hub_profile.user_capacity.emplace(settings.login.users); }
    auto& view = settings.configuration;
    const auto timeouts = database::effective_timeouts(settings.database);
    view.database_transport = api::DatabaseTransport::tcp;
    view.administrative_services = false;
    view.database_enabled = settings.database.enabled;
    view.ban_management = view.database_enabled && !settings.account_key.empty();
    view.authentication_enabled = !settings.account_key.empty();
    view.timeout_seconds = settings.database.timeout;
    view.connect_timeout_seconds = timeouts.connect;
    view.read_timeout_seconds = timeouts.read;
    view.write_timeout_seconds = timeouts.write;
    view.attempts = settings.login.authentication_limits;
    view.login = settings.limits;
    view.roles = settings.login.roles;
    return settings;
}
} // namespace dc24h::windows
