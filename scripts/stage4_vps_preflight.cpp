#include "preflight.hpp"
#include "command.hpp"

#include <algorithm>
#include <filesystem>
#include <iostream>
#include <regex>
#include <sstream>
#include <string_view>

namespace {
namespace fs = std::filesystem;
using dc24h::operations::command;
using nlohmann::json;

constexpr auto hostname = "server-747585786.dc24h.eu";
constexpr auto ipv4 = "62.171.156.32";
constexpr auto unit = "dc24h.eu.service";

const char* pass(bool success) { return success ? "PASS" : "FAIL"; }

bool active(const char* service) { return command({"systemctl", "is-active", service}) == "active"; }

void check_certificate(json& checks) {
    const auto certificate = fs::path("/etc/letsencrypt/live") / hostname / "fullchain.pem";
    if (!fs::is_regular_file(certificate) || !command({"openssl", "version"})) {
        checks["letsencrypt_7_days"] = checks["letsencrypt_exact_hostname"] = "UNVERIFIED";
        return;
    }
    checks["letsencrypt_7_days"] = pass(command({"openssl", "x509", "-in", certificate, "-noout",
                                                 "-checkend", "604800"}).has_value());
    const auto san = command({"openssl", "x509", "-in", certificate, "-noout", "-ext", "subjectAltName"});
    static const std::regex dns(R"((^|[,\n])\s*DNS:server-747585786\.dc24h\.eu\s*($|,))");
    checks["letsencrypt_exact_hostname"] = pass(san && std::regex_search(*san, dns));
}

json preflight() {
    json checks = json::object();
    const auto dns = command({"getent", "ahostsv4", hostname});
    bool approved = false;
    if (dns) {
        std::istringstream answers(*dns);
        for (std::string line, address; std::getline(answers, line);) {
            std::istringstream fields(line);
            approved |= (fields >> address) && address == ipv4;
        }
    }
    checks["dns_approved_ipv4"] = dns ? pass(approved) : "UNVERIFIED";
    if (const auto output = command({"ss", "-lnt"})) {
        checks.update(dc24h::stage4::evaluate_listeners(*output));
    } else {
        checks["listening_ports"] = "UNVERIFIED";
    }
    const auto node = command({"node", "--version"}).value_or("");
    static const std::regex node_version(R"(v([0-9]{1,6})\.([0-9]{1,6})\.[0-9]+)");
    std::smatch version;
    const bool usable = std::regex_match(node, version, node_version) &&
        (std::stoi(version[1]) > 22 || (version[1] == "22" && std::stoi(version[2]) >= 12));
    checks["node_usable_runtime"] = pass(usable);
    checks["msmtp_installed"] = pass(fs::is_regular_file("/usr/bin/msmtp"));
    const auto account = command({"getent", "passwd", "dc24h-webadmin"}).value_or("");
    static const std::regex service_uid(R"(dc24h-webadmin:[^:]*:[1-9][0-9]*:.*)");
    checks["webadmin_dedicated_uid"] = std::regex_match(account, service_uid) ? "PASS" : "NOT_CONFIGURED";
    constexpr auto service_node = "/opt/dc24h/node24/bin/node";
    static const std::regex node24(R"(v24\.[0-9]+\.[0-9]+)");
    checks["webadmin_node24"] = fs::is_regular_file(service_node)
        ? pass(std::regex_match(command({service_node, "--version"}).value_or(""), node24)) : "NOT_CONFIGURED";
    const bool unified = active(unit);
    checks["webadmin_bridge"] = (unified && fs::is_socket("/run/dc24h-stage4-bridge/bridge.sock")) ||
        active("dc24h-stage4-bridge.service") ? "PASS" : "DISABLED";
    if (command({"systemctl", "--version"})) {
        checks["hub_service"] = unified || active("dc24h-stage3-adcs.service") || active("dc24h.service")
            ? "PASS" : "UNVERIFIED";
    }
    checks["apache_syntax"] = fs::is_regular_file("/usr/sbin/apache2ctl")
        ? pass(command({"/usr/sbin/apache2ctl", "configtest"}).has_value()) : "UNVERIFIED";
    check_certificate(checks);
    for (const auto* key : {"real_smtp_delivery", "verified_mailbox_code", "real_backend_role_revocation",
                            "external_https_ingress", "systemd_restart_rollback", "independent_cookie_review"}) {
        checks[key] = "NOT_TESTED";
    }
    return checks;
}
} // namespace

int main(int argc, char** argv) {
    if (argc != 1) {
        const bool help = argc == 2 && std::string_view(argv[1]) == "--help";
        (help ? std::cout : std::cerr) << "Usage: dc24h-stage4-vps-preflight\n";
        return help ? 0 : 2;
    }
    try {
        const auto checks = preflight();
        std::cout << json{{"schema", 1}, {"stage", "IV"}, {"scope", "read_only_vps_console"},
                          {"checks", checks}}.dump(2) << '\n';
        return std::ranges::find(checks, "FAIL") != checks.end() ? 1 : 0;
    } catch (const std::exception&) {
        std::cerr << "Stage IV preflight could not read local host metadata.\n";
        return 1;
    }
}
