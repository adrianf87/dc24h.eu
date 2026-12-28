#include "support.hpp"

#include "../command.hpp"

#include <curl/curl.h>

#include <array>
#include <memory>
#include <stdexcept>

namespace dc24h::installer {
namespace {
constexpr std::array split_units{"dc24h-stage3-adcs.service", "dc24h-stage4-auth.service",
    "dc24h-stage4-bridge.service", "dc24h-stage4-webadmin.service"};
constexpr std::size_t response_limit = 8192;

std::size_t receive(char* data, std::size_t size, std::size_t count, void* context) noexcept {
    auto& body = *static_cast<std::string*>(context);
    const auto bytes = size * count;
    if (bytes > response_limit - body.size()) {
        return 0;
    }
    body.append(data, bytes);
    return bytes;
}
} // namespace

nlohmann::json release_services(const std::filesystem::path& source) {
    using nlohmann::json;
    json programs = {"dc24h", "dc24h-owner", "dc24h-account-admin"};
    if (std::filesystem::is_regular_file(source / "src/service_control/controller.cpp")) {
        programs.push_back("dc24h-service-controller");
    }
    if (std::filesystem::is_regular_file(source / "src/service/main.cpp")) {
        programs.push_back("dc24h-service");
    }
    if (std::filesystem::is_regular_file(source / "src/operations/installer/main.cpp")) {
        programs.push_back("dc24h-install-support");
    }
    if (std::filesystem::is_regular_file(source / "src/operations/installer/installer_main.cpp")) {
        programs.push_back("dc24h-install");
    }
    if (std::filesystem::is_regular_file(source / "src/operations/stage4/bridge_main.cpp")) {
        programs.push_back("dc24h-stage4-webadmin-bridge");
        programs.push_back("dc24h-stage4-vps-preflight");
    }
    if (std::filesystem::is_regular_file(source / "src/operations/tls_renewal/main.cpp")) {
        programs.push_back("dc24h-tls-renewal");
        programs.push_back("dc24h-tls-certbot-deploy-hook");
    }
    const bool unified = std::filesystem::is_regular_file(source / "config/dc24h.eu.service.example");
    return {{"programs", programs}, {"units", unified ? json::array({unified_unit}) : json(split_units)},
            {"managed_units", managed_units()}};
}

std::vector<std::string> managed_units() {
    std::vector<std::string> result{unified_unit};
    result.insert(result.end(), split_units.begin(), split_units.end());
    return result;
}

std::vector<std::string> installation_units() {
    auto result = managed_units();
    result.insert(result.end(), {"dc24h.service", "dc24h-twilight.service"});
    for (const std::string_view unit : split_units) {
        result.emplace_back("dc24h-twilight-" + std::string(unit.substr(6)));
    }
    return result;
}

void check_remote_gateway_stopped() {
    for (const std::string unit : {"dc24h-remote-gateway.service", "dc24h-twilight-remote-gateway.service"}) {
        const auto state = operations::command({"/usr/bin/systemctl", "show", "-p", "ActiveState", "--value", unit});
        if (!state || *state != "inactive") {
            throw std::invalid_argument("Stop " + unit + " before replacing WebAdmin files");
        }
    }
}

bool webadmin_ready() {
    const std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> curl(curl_easy_init(), curl_easy_cleanup);
    const std::unique_ptr<curl_slist, decltype(&curl_slist_free_all)>
        headers(curl_slist_append(nullptr, "X-DC24H-Stage4-IP: 127.0.0.1"), curl_slist_free_all);
    if (!curl || !headers) {
        return false;
    }
    std::string body;
    body.reserve(response_limit);
    long response = 0;
    if (curl_easy_setopt(curl.get(), CURLOPT_URL, "http://127.0.0.1:4278/stage4/v1/challenge") != CURLE_OK ||
        curl_easy_setopt(curl.get(), CURLOPT_PROXY, "") != CURLE_OK ||
        curl_easy_setopt(curl.get(), CURLOPT_TIMEOUT_MS, 1000L) != CURLE_OK ||
        curl_easy_setopt(curl.get(), CURLOPT_NOSIGNAL, 1L) != CURLE_OK ||
        curl_easy_setopt(curl.get(), CURLOPT_HTTPHEADER, headers.get()) != CURLE_OK ||
        curl_easy_setopt(curl.get(), CURLOPT_WRITEFUNCTION, receive) != CURLE_OK ||
        curl_easy_setopt(curl.get(), CURLOPT_WRITEDATA, &body) != CURLE_OK ||
        curl_easy_perform(curl.get()) != CURLE_OK ||
        curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &response) != CURLE_OK || response != 200) {
        return false;
    }
    const auto parsed = nlohmann::json::parse(body, nullptr, false);
    return parsed.is_object() && parsed.contains("schema") && parsed.at("schema") == 1;
}

} // namespace dc24h::installer
