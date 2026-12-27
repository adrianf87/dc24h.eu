#pragma once

#include "install_host.hpp"

#include <map>

namespace dc24h::installer {

using Fields = std::map<std::string, std::string, std::less<>>;
inline constexpr auto default_hub_label = "dc24h.eu";
inline constexpr auto default_hub_description = "Direct Connect hub";

struct Endpoint {
    std::string domain;
    std::string public_ipv4;
    std::string bind_ipv4;
    std::string port;
    std::string fullchain;
    std::string private_key;
};

struct HubEndpoint : Endpoint {
    std::string adc_port;
    std::optional<std::string> bind_ipv6;

    Strings addresses() const;
    std::vector<std::pair<std::string, std::string>> listeners() const;
};

struct DatabaseSettings {
    std::string name;
    std::string host;
    std::string port;
    std::string socket;
    std::string user;
    std::string password;

    bool local() const;
    Json connection() const;
};

struct InstallSettings {
    fs::path node;
    std::string jobs;
    Endpoint web;
    std::string web_scheme = "https";
    HubEndpoint hub;
    std::optional<std::string> hub_home;
    std::string hub_name;
    DatabaseSettings db;
    std::string db_admin;
    std::string db_admin_password;
    std::string webadmin_owner;
    std::string admin_email;
    std::string hub_owner;
    std::string hub_owner_cid;
    std::string webadmin_password;
    std::string hub_owner_password;
    std::string hub_owner_adc_password;
    std::string smtp_password;
    Fields smtp;
    fs::path credentials_output;
    bool reset_install = false;
    bool reset_database = false;
    bool import_existing_users = false;

    DatabaseSettings admin() const;
};

void to_json(Json& out, const Endpoint& endpoint);
void to_json(Json& out, const HubEndpoint& endpoint);
void from_json(const Json& in, DatabaseSettings& settings);
Json installation_plan(const InstallSettings& settings);
Json plan_with_added_listeners(Json plan, const Json& hub);
Strings describe_plan_diff(const Json& saved, const Json& current, const std::string& prefix = {});
std::optional<std::string> optional_string(const Json& input);

bool dns_name(std::string_view value);
bool listener_port(std::string_view value);
bool build_jobs(std::string_view jobs);
std::string default_adc_port(std::string_view web, std::string_view adcs);
std::string detect_wan_ipv4(const std::string& preferred = {});
std::optional<std::string> resolve_bind_ipv6(std::string_view value);
bool tls_path_syntax(std::string_view value);
void validate_listener_conflicts(const Endpoint& web, const HubEndpoint& hub);
void check_bindings(const Endpoint& web, const HubEndpoint& hub, std::string_view scheme);
void verify_tcp_listener(std::string_view protocol, const std::string& address, const std::string& port);
std::string origin(std::string_view scheme, const std::string& domain, const std::string& port);

Fields parse_config_file(const fs::path& path);
bool parse_bool(std::string_view value, std::string_view key);
Fields smtp_settings(const Fields& config);
InstallSettings load_install_settings(const Fields& config, std::string detected_cpus, bool require_tls_files = true);
InstallSettings terminal_install_settings(const std::string& detected);

} // namespace dc24h::installer
