#include "install_settings.hpp"

#include "dc24h/text/public_text.hpp"
#include "support.hpp"

#include <utf8proc.h>

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <regex>
#include <set>
#include <sstream>
#include <termios.h>

namespace dc24h::installer {
namespace {
using storage::FileDescriptor;

const std::regex host_syntax("[A-Za-z0-9][A-Za-z0-9.-]{0,252}");
const std::regex socket_syntax(R"(/run/(?:[a-z0-9_-]+/)+[a-z0-9_.-]+\.sock)");
const std::regex sql_identifier("[a-z][a-z0-9_]{0,26}");
const std::set<std::string, std::less<>> reserved_databases{
    "mysql", "sys", "information_schema", "performance_schema", "dc24h_stage4_test"};
const std::set<std::string, std::less<>> reserved_users{"root", "mysql", "mariadb", "admin"};

bool matches(std::string_view value, const std::regex& syntax) {
    return std::regex_match(value.begin(), value.end(), syntax);
}

bool port(std::string_view value) {
    static const std::regex syntax("[1-9][0-9]{0,4}");
    return matches(value, syntax) && std::stoi(std::string(value)) <= 65535;
}

bool adc_port(std::string_view value) {
    return lowercase(std::string(value)) == "none" || listener_port(value);
}

bool tls_file(std::string_view value) {
    return tls_path_syntax(value) && fs::is_regular_file(fs::path(value));
}

bool ipv4(std::string_view value) {
    in_addr address{};
    if (::inet_pton(AF_INET, std::string(value).c_str(), &address) != 1) {
        return false;
    }
    const auto host = ntohl(address.s_addr);
    return host != 0 && (host >> 24U) < 224U;
}

bool suitable_wan_ipv4(const std::string& value, bool accept_link_local) {
    return ipv4(value) && !value.starts_with("127.") &&
        (accept_link_local || !value.starts_with("169.254."));
}

std::optional<std::string> ipv6_address(const std::string& value, bool bind_only) {
    in6_addr address{};
    if (::inet_pton(AF_INET6, value.c_str(), &address) != 1 ||
        (bind_only && (IN6_IS_ADDR_LINKLOCAL(&address) || IN6_IS_ADDR_MULTICAST(&address) || IN6_IS_ADDR_V4MAPPED(&address)))) {
        return std::nullopt;
    }
    std::array<char, INET6_ADDRSTRLEN> normalized{};
    require(::inet_ntop(AF_INET6, &address, normalized.data(), normalized.size()) != nullptr,
            "Cannot normalize IPv6 address");
    return normalized.data();
}

Strings assigned_addresses(bool ipv6, const Strings& extra = {}) {
    Strings command{"ip", "-j", ipv6 ? "-6" : "-4", "address", "show"};
    command.insert(command.end(), extra.begin(), extra.end());
    const auto interfaces = read_json(capture(std::move(command)));
    Strings assigned;
    for (const auto& interface : interfaces) {
        if (!interface.contains("addr_info")) {
            continue;
        }
        for (const auto& address : interface.at("addr_info")) {
            if (address.contains("local")) {
                auto value = address.at("local").get<std::string>();
                if (!ipv6) {
                    assigned.push_back(std::move(value));
                } else if (auto normalized = ipv6_address(value, false)) {
                    assigned.push_back(std::move(*normalized));
                }
            }
        }
    }
    return assigned;
}

std::string route_source(bool ipv6, const char* destination) {
    CommandOptions options;
    options.capture = options.quiet = true;
    const auto route = execute_command({"ip", "-j", ipv6 ? "-6" : "-4", "route", "get", destination}, options);
    if (route.status == 0) {
        const auto entries = Json::parse(route.output, nullptr, false);
        if (entries.is_array() && !entries.empty() && entries.front().is_object()) {
            return entries.front().value("prefsrc", "");
        }
    }
    return {};
}

std::string configured_value(const Fields& fields, std::string_view name, std::string fallback = {}) {
    const auto entry = fields.find(name);
    return entry == fields.end() ? std::move(fallback) : entry->second;
}

std::string required_value(const Fields& fields, const char* name,
                           const std::function<bool(std::string_view)>& valid, std::string fallback = {}) {
    auto value = configured_value(fields, name);
    if (value.empty()) {
        value = std::move(fallback);
    }
    require(valid(value), std::string("Invalid configuration value for ") + name);
    return value;
}

bool auto_address(std::string_view value) {
    const auto lower = lowercase(std::string(value));
    return lower.empty() || lower == "auto" || lower == "wan";
}

std::string bind_ipv4(const std::string& value, const std::string& preferred, const char* setting) {
    if (auto_address(value) || value == "0.0.0.0") {
        return detect_wan_ipv4(preferred);
    }
    require(ipv4(value), std::string("Invalid configuration value for ") + setting);
    return value;
}

bool db_host(std::string_view value) {
    return matches(value, host_syntax);
}

bool db_socket(std::string_view value) {
    return value.empty() || lowercase(std::string(value)) == "none" || matches(value, socket_syntax);
}

bool db_name(std::string_view value) {
    return matches(value, sql_identifier) && !reserved_databases.contains(value);
}

bool db_user(std::string_view value) {
    return matches(value, sql_identifier) && !reserved_users.contains(value);
}

bool owner_login(std::string_view value) {
    static const std::regex syntax("[A-Za-z0-9][A-Za-z0-9_.-]{0,63}");
    return matches(value, syntax) && lowercase(std::string(value)) != "guest";
}

bool owner_email(std::string_view value) {
    static const std::regex syntax(R"([a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?)",
        std::regex::icase);
    return value.size() <= 254 && value.find("..") == value.npos && matches(value, syntax);
}

bool owner_cid(std::string_view value) {
    static const std::regex syntax("[A-Z2-7]{38}[AIQY]");
    return value.empty() || matches(value, syntax);
}

bool smtp_user(std::string_view value) {
    static const std::regex syntax("[A-Za-z0-9@._+%-]{1,254}");
    return matches(value, syntax);
}

bool credentials_path(std::string_view value) {
    const fs::path path(value);
    return value.empty() || (tls_path_syntax(value) && value.ends_with(".txt") &&
        std::ranges::none_of(path, [](const fs::path& part) { return part == ".."; }));
}

bool valid_utf8(std::string_view value, std::vector<utf8proc_int32_t>* points = nullptr) {
    while (!value.empty()) {
        utf8proc_int32_t point{};
        const auto size = utf8proc_iterate(reinterpret_cast<const utf8proc_uint8_t*>(value.data()),
            static_cast<utf8proc_ssize_t>(value.size()), &point);
        if (size <= 0) {
            return false;
        }
        if (points) {
            points->push_back(point);
        }
        value.remove_prefix(static_cast<std::size_t>(size));
    }
    return true;
}

bool valid_password(std::string_view value, std::size_t minimum) {
    static const std::regex placeholder(
        R"((?:password|administrator|admin|root|changeme|replace|secret|example|placeholder|1234|qwerty|test)[0-9!@#$._-]*)",
        std::regex::icase);
    std::vector<utf8proc_int32_t> points;
    if (value.size() > 1024 || !valid_utf8(value, &points) ||
        std::ranges::any_of(points, [](auto point) { return point < 32 || point == 127; })) {
        return false;
    }
    if (!minimum) {
        return true;
    }
    const auto whitespace = [](auto point) {
        const auto category = utf8proc_category(point);
        return category == UTF8PROC_CATEGORY_ZS || category == UTF8PROC_CATEGORY_ZL ||
            category == UTF8PROC_CATEGORY_ZP || point == 0x85;
    };
    return points.size() >= minimum && !whitespace(points.front()) && !whitespace(points.back()) &&
        std::set(points.begin(), points.end()).size() >= 8 && !matches(value, placeholder);
}

std::string explicit_password(const Fields& fields, const char* key, std::size_t minimum) {
    auto value = configured_value(fields, key);
    require(valid_password(value, minimum), std::string("Invalid configuration value for ") + key +
            " (set an explicit password with at least " + std::to_string(minimum) + " characters)");
    return value;
}

void distinct_passwords(const InstallSettings& settings) {
    require(std::set{settings.webadmin_password, settings.hub_owner_password,
            settings.db.password, settings.smtp_password}.size() == 4,
            "Use distinct WebAdmin Owner, Hub Owner, hub database and SMTP passwords.");
    const auto& adc = settings.hub_owner_adc_password;
    require(adc.empty() || (adc != settings.hub_owner_password && adc != settings.webadmin_password &&
            adc != settings.db.password && adc != settings.smtp_password), "Use a distinct Hub Owner ADC password.");
}

class TerminalEcho {
public:
    TerminalEcho() {
        require(::tcgetattr(STDIN_FILENO, &saved_) == 0, "A terminal is required for password entry");
        auto hidden = saved_;
        hidden.c_lflag &= static_cast<tcflag_t>(~ECHO);
        require(::tcsetattr(STDIN_FILENO, TCSAFLUSH, &hidden) == 0, "Cannot hide terminal password input");
    }
    ~TerminalEcho() { (void)::tcsetattr(STDIN_FILENO, TCSANOW, &saved_); }
private:
    termios saved_{};
};

std::string hidden_line(const std::string& label) {
    const TerminalEcho echo;
    std::cout << label << ": " << std::flush;
    std::string value;
    const bool read = static_cast<bool>(std::getline(std::cin, value));
    std::cout << '\n';
    check_interrupted();
    require(read, "Installation interrupted.");
    return value;
}

std::string read_password(const std::string& label, std::size_t minimum = 0, bool repeat = false) {
    for (;;) {
        auto value = hidden_line(label);
        if (!valid_password(value, minimum)) {
            std::cout << "Use a single-line password with at least " << minimum
                      << " characters. New passwords need eight distinct characters and no surrounding whitespace.\n";
        } else if (!repeat || hidden_line("Confirm password") == value) {
            return value;
        } else {
            std::cout << "Passwords differ. Try again.\n";
        }
    }
}

Endpoint ask_endpoint(const std::string& label, const std::string& default_port, const Endpoint* shared = nullptr,
                      bool tls = true) {
    std::cout << "Enter the " << label << " endpoint (WAN).\n";
    Endpoint result;
    std::optional<std::string> detected;
    if (shared) {
        result.domain = shared->domain;
        result.public_ipv4 = shared->public_ipv4;
        detected = shared->bind_ipv4;
    } else {
        result.domain = lowercase(ask(label + " DNS domain", dns_name));
        try {
            detected = detect_wan_ipv4();
        } catch (const upgrade::Error&) {
            check_interrupted();
        }
        result.public_ipv4 = ask(label + " public IPv4", ipv4, detected);
        try {
            detected = detect_wan_ipv4(result.public_ipv4);
        } catch (const upgrade::Error&) {
            check_interrupted();
            detected = result.public_ipv4;
        }
    }
    const auto bind = ask(label + " WAN bind IPv4 (or auto)", [](std::string_view value) {
        return auto_address(value) || value == "0.0.0.0" || ipv4(value);
    }, detected);
    result.bind_ipv4 = bind_ipv4(bind, result.public_ipv4, label.c_str());
    result.port = ask(label + " TCP port (except 3306 and 4278)", listener_port, default_port);
    if (!tls) { return result; }
    if (shared && !shared->fullchain.empty() && confirm("Use the WebAdmin TLS certificate for " + label, true)) {
        result.fullchain = shared->fullchain;
        result.private_key = shared->private_key;
    } else {
        const auto certificates = "/etc/letsencrypt/live/" + result.domain + '/';
        result.fullchain = ask(label + " TLS full chain (absolute path)", tls_file, certificates + "fullchain.pem");
        result.private_key = ask(label + " TLS private key (absolute path)", tls_file, certificates + "privkey.pem");
    }
    return result;
}

} // namespace

#include "install_settings_endpoint_plan.inc"

#include "install_settings_settings_input.inc"

} // namespace dc24h::installer
