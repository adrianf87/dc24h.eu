// Read-only VPS console inventory; never mails, modifies or starts services.
#include "ci_evidence_policy.hpp"
#include <netdb.h>
#include <iostream>
#include <optional>
#include <sstream>

namespace {
using ci_evidence::Json;
namespace fs = ci_tool::fs;
constexpr const char* host = "server-747585786.dc24h.eu";
constexpr const char* ipv4 = "62.171.156.32";

bool available(const std::string& executable) {
    const char* raw = std::getenv("PATH");
    if (!raw) return false;
    std::istringstream paths(raw);
    std::string directory;
    while (std::getline(paths, directory, ':')) {
        if (directory.empty()) directory = ".";
        if (::access((fs::path(directory) / executable).c_str(), X_OK) == 0) return true;
    }
    return false;
}
std::optional<std::string> command(const std::vector<std::string>& args) {
    try {
        const auto result = ci_evidence::command(args, {}, 5, 64 * 1024);
        if (result.code == 0) return ci_evidence::trim(result.output);
    } catch (const std::exception&) { }
    return std::nullopt;
}
std::vector<std::string> listening_port(const std::string& lines, int port) {
    std::vector<std::string> hosts;
    std::istringstream stream(lines);
    std::string line;
    while (std::getline(stream, line)) {
        std::istringstream cols(line);
        std::vector<std::string> fields;
        std::string token;
        while (cols >> token) fields.push_back(token);
        if (fields.size() < 5 || fields[0] != "LISTEN") continue;
        auto& local = fields[3];
        const auto split = local.rfind(':');
        if (split == std::string::npos || local.substr(split + 1) != std::to_string(port)) continue;
        auto address = local.substr(0, split);
        if (address.size() > 1 && address.front() == '[' && address.back() == ']')
            address = address.substr(1, address.size() - 2);
        hosts.push_back(address);
    }
    return hosts;
}
Json evaluate_listeners(const std::string& lines) {
    const auto hub = listening_port(lines, 1512);
    const auto adc = listening_port(lines, 1511);
    const auto node = listening_port(lines, 4278);
    const auto apache = listening_port(lines, 7278);
    return {{"hub_adcs_1512", hub.empty() ? "FAIL" : "PASS"},
        {"no_adc_1511", adc.empty() ? "PASS" : "FAIL"},
        {"node_4278_loopback_only", std::all_of(node.begin(), node.end(),
            [](const auto& address) { return address == "127.0.0.1" || address == "::1"; })
            ? "PASS" : "FAIL"},
        {"apache_7278", apache.empty() ? "DISABLED" : "PRESENT"}};
}
Json inventory() {
    Json checks = Json::object();
    struct addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* info = nullptr;
    const int status = ::getaddrinfo(host, nullptr, &hints, &info);
    if (status != 0) checks["dns_approved_ipv4"] = "UNVERIFIED";
    else {
        bool present = false;
        for (auto* node = info; node; node = node->ai_next) {
            char buffer[NI_MAXHOST];
            if (::getnameinfo(node->ai_addr, node->ai_addrlen, buffer, sizeof(buffer),
                              nullptr, 0, NI_NUMERICHOST) == 0 && ipv4 == std::string(buffer))
                present = true;
        }
        checks["dns_approved_ipv4"] = present ? "PASS" : "FAIL";
        ::freeaddrinfo(info);
    }
    if (available("ss")) {
        const auto sockets = command({"ss", "-lnt"});
        if (sockets) checks.update(evaluate_listeners(*sockets));
        else checks["listening_ports"] = "UNVERIFIED";
    } else checks["listening_ports"] = "UNVERIFIED";
    const auto node = available("node") ? command({"node", "--version"}) : std::nullopt;
    static const std::regex node_version(R"(v([0-9]+)\.([0-9]+)\.([0-9]+))");
    std::smatch match;
    bool modern = false;
    if (node && std::regex_match(*node, match, node_version)) {
        const int major = std::stoi(match[1]);
        const int minor = std::stoi(match[2]);
        modern = major > 22 || (major == 22 && minor >= 12);
    }
    checks["node_usable_runtime"] = modern ? "PASS" : "FAIL";
    checks["msmtp_installed"] = fs::is_regular_file("/usr/bin/msmtp") ? "PASS" : "FAIL";
    const auto user = command({"getent", "passwd", "dc24h-webadmin"});
    bool dedicated = false;
    if (user) {
        std::istringstream parts(*user);
        std::vector<std::string> fields;
        std::string field;
        while (std::getline(parts, field, ':')) fields.push_back(field);
        dedicated = fields.size() > 2 && fields[0] == "dc24h-webadmin" &&
            !fields[2].empty() && fields[2] != "0";
    }
    checks["webadmin_dedicated_uid"] = dedicated ? "PASS" : "NOT_CONFIGURED";
    const fs::path service_node("/opt/dc24h/node24/bin/node");
    if (fs::is_regular_file(service_node)) {
        const auto version = command({service_node.string(), "--version"});
        static const std::regex exact24(R"(v24\.[0-9]+\.[0-9]+)");
        checks["webadmin_node24"] = version && std::regex_match(*version, exact24)
            ? "PASS" : "FAIL";
    } else checks["webadmin_node24"] = "NOT_CONFIGURED";
    checks["webadmin_bridge"] = command({"systemctl", "is-active", "dc24h-stage4-bridge.service"}) ==
        std::optional<std::string>("active") ? "PASS" : "DISABLED";
    if (available("systemctl")) {
        auto state = command({"systemctl", "is-active", "dc24h-stage3-adcs.service"});
        if (!state) state = command({"systemctl", "is-active", "dc24h.service"});
        checks["hub_service"] = state == std::optional<std::string>("active") ? "PASS" : "UNVERIFIED";
    }
    checks["apache_syntax"] = !available("apache2ctl") ? "UNVERIFIED" :
        command({"apache2ctl", "configtest"}).has_value() ? "PASS" : "FAIL";
    const fs::path certificate = fs::path("/etc/letsencrypt/live") / host / "fullchain.pem";
    if (fs::is_regular_file(certificate) && available("openssl")) {
        const auto valid = command({"openssl", "x509", "-in", certificate.string(),
                                    "-noout", "-checkend", "604800"});
        const auto san = command({"openssl", "x509", "-in", certificate.string(),
                                  "-noout", "-ext", "subjectAltName"});
        checks["letsencrypt_7_days"] = valid ? "PASS" : "FAIL";
        checks["letsencrypt_exact_hostname"] = san && san->find(std::string("DNS:") + host) !=
            std::string::npos ? "PASS" : "FAIL";
    } else {
        checks["letsencrypt_7_days"] = "UNVERIFIED";
        checks["letsencrypt_exact_hostname"] = "UNVERIFIED";
    }
    for (const char* pending : {"real_smtp_delivery", "verified_mailbox_code",
        "real_backend_role_revocation", "external_https_ingress", "systemd_restart_rollback",
        "independent_cookie_review"}) checks[pending] = "NOT_TESTED";
    return {{"schema", 1}, {"stage", "IV"}, {"scope", "read_only_vps_console"},
        {"checks", checks}};
}
} // namespace

int main(int argc, char**) {
    if (argc != 1) {
        std::cerr << "Usage: stage4_vps_preflight\n";
        return 2;
    }
    try {
        const auto report = inventory();
        std::cout << report.dump(2) << '\n';
        for (auto it = report.at("checks").begin(); it != report.at("checks").end(); ++it)
            if (it.value() == "FAIL") return 1;
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "VPS read-only inventory refused: " << error.what() << '\n';
        return 1;
    }
}
