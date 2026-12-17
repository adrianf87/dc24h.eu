#include "hub_config.hpp"

#include "support.hpp"
#include "upgrade.hpp"

#include <array>
#include <charconv>
#include <fstream>
#include <sstream>

namespace dc24h::installer {
namespace {
namespace fs = std::filesystem;
using nlohmann::json;
using upgrade::require;

std::string value(const json& values, std::string_view key) {
    const auto text = values.at(std::string(key)).get<std::string>();
    require(text.find_first_of("\r\n") == text.npos && text.find('\0') == text.npos,
            "Invalid installer value for " + std::string(key));
    return text;
}

std::string listener(const std::string& address, const std::string& port) {
    return (address.find(':') == address.npos ? address : '[' + address + ']') + ':' + port;
}

bool low_port(const std::string& port) {
    unsigned number{};
    const auto end = port.data() + port.size();
    const auto result = std::from_chars(port.data(), end, number);
    require(result.ec == std::errc{} && result.ptr == end && number > 0 && number <= 65535, "Invalid hub listener port");
    return number < 1024;
}

void substitute(std::string& text, std::string_view key, std::string_view replacement) {
    for (auto position = text.find(key); position != text.npos; position = text.find(key, position + replacement.size())) {
        text.replace(position, key.size(), replacement);
    }
}
} // namespace

json render_hub_config(const json& request) {
    const fs::path source = value(request, "source");
    const auto& home_value = request.at("home");
    const auto home = home_value.is_null() ? std::nullopt : std::optional(home_value.get<std::string>());
    const auto paths = install_paths(home);
    const auto state = value(paths, "hub_state");
    const auto features = release_features(source);
    const auto unit = release_services(source).at("units").at(0).get<std::string>();
    const bool unified = unit == unified_unit;
    const auto tls = unified ? "/run/dc24h-stage3-api" : "/run/credentials/" + unit;

    const auto& hub = request.at("hub");
    const auto adc = value(hub, "adc_port");
    const auto adcs = value(hub, "port");
    const bool adcs_low = low_port(adcs);
    const bool adc_low = adc != "none" && low_port(adc);
    const bool bind_low = adcs_low || adc_low;
    std::vector<std::string> addresses{value(hub, "bind_ipv4")};
    if (!hub.at("bind_ipv6").is_null()) {
        addresses.push_back(value(hub, "bind_ipv6"));
    }

    std::ostringstream config;
    config << "[network]\n";
    if (adc == "none") {
        config << "listen = none\n";
    } else {
        for (const auto& address : addresses) {
            config << "listen = " << listener(address, adc) << '\n';
        }
    }
    for (const auto& address : addresses) {
        config << "adcs_listen = " << listener(address, adcs) << '\n';
    }
    config << "\n[tls]\ncertificate = " << tls << "/adcs-chain.pem\nprivate_key = " << tls << "/adcs-key.pem\n"
           << "\n[database]\nenabled = on\nsocket =";
    const auto socket = value(request, "db_socket");
    if (socket.empty()) {
        config << "\nhost = " << value(request, "db_host") << "\nport = " << value(request, "db_port");
    } else {
        config << ' ' << socket;
    }
    config << "\nname = " << value(request, "database") << "\nuser = " << value(request, "user")
           << "\npassword_file = " << state << "/database.password\n"
           << "\n[api]\nenabled = on\nsocket = /run/dc24h-stage3-api/hub.sock\ntoken_file = " << state << "/api.token\n"
           << "\n[authentication]\nenabled = on\nkey_file = " << state << "/adc.key\nmax_accounts = 1024\nrequire_tls = on\n";
    if (home) {
        config << "\n[chat]\nmotd_file = motd\n";
    }
    if (features.at("profile") == true) {
        config << "\n[hub]\nprofile_file = " << value(paths, "hub_profile_file") << '\n';
        if (features.at("language") == true) {
            config << "language_directory = language\n";
        }
    } else if (features.at("name") == true) {
        config << "\n[hub]\nname_file = " << value(paths, "hub_name_file") << '\n';
    }
    if (fs::is_regular_file(source / "include/dc24h/configuration/hublist.hpp")) {
        config << "\n[hublist]\nsettings_file = " << state << "/hublist.ini\n";
    }

    std::ifstream input(source / "config" / (unit + ".example"));
    require(input.good(), "Cannot read systemd unit template");
    std::string rendered{std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
    const auto fullchain = value(hub, "fullchain");
    const bool managed_tls = home && features.at("certificates") == true &&
        fs::path(fullchain).parent_path() == fs::path(value(paths, "ssl")) / "hub/current";
    auto write_paths = state + ' ' + value(paths, "web_auth") + ' ' + value(paths, "web_mail");
    if (managed_tls) {
        write_paths += ' ' + value(paths, "ssl");
    }
    if (home && unified) {
        write_paths += ' ' + (fs::path(*home) / "logs").string();
    }
    const std::array<std::pair<std::string_view, std::string>, 9> replacements{{
        {"@HUB_HOSTNAME@", request.at("trusted_certificate") == true ? value(hub, "domain") : ""},
        {"@HUB_FULLCHAIN@", fullchain}, {"@HUB_KEY@", value(hub, "private_key")},
        {"@HUB_CAPABILITY@", bind_low ? "CAP_NET_BIND_SERVICE" : ""},
        {"@HUB_BIND_LOW_PORT@", bind_low ? "yes" : "no"}, {"@HUB_HOME@", home.value_or("")},
        {"@MANAGED_CERTIFICATES@", managed_tls ? "yes" : "no"},
        {"@WEBADMIN_CONFIG@", value(paths, "web_config")}, {"@DATA_WRITE_PATHS@", write_paths}
    }};
    for (const auto& [key, replacement] : replacements) {
        substitute(rendered, key, replacement);
    }
    if (home && (*home == "/home" || home->starts_with("/home/"))) {
        substitute(rendered, "ProtectHome=true", "ProtectHome=tmpfs\nBindPaths=" + *home);
    }
    return {{"config", config.str()}, {"unit", rendered}, {"unit_name", unit}, {"features", features}};
}
} // namespace dc24h::installer
