#pragma once

#include "deployment.hpp"
#include "web_portal.hpp"

#include <functional>

namespace dc24h::installer {

struct BrowserEndpoints {
    Endpoint web;
    HubEndpoint hub;
    EndpointCertificate certificate;
    bool generate_hub_certificate = false;
};

BrowserEndpoints browser_endpoints(const fs::path& source, const WebSetupSettings& web, const Json& form,
                                   const Json& installed);
Json browser_result(const InstallSettings& settings, bool public_trust);
void quiesce_activation(const Strings& units, const std::function<std::string(Strings)>& invoke);
void run_web_install(const fs::path& source, const fs::path& support, const Strings& additional_sources,
                     const std::string& port);

} // namespace dc24h::installer
