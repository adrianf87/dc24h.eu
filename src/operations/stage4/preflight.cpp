#include "preflight.hpp"

#include <sstream>
#include <string>

namespace dc24h::stage4 {

nlohmann::json evaluate_listeners(std::string_view output) {
    bool hub = false, forbidden_adc = false, public_node = false, apache = false;
    std::istringstream lines{std::string(output)};
    for (std::string line; std::getline(lines, line);) {
        std::istringstream columns(line);
        std::string state, receive, send, local, peer;
        if (!(columns >> state >> receive >> send >> local >> peer) || state != "LISTEN") {
            continue;
        }
        const auto colon = local.rfind(':');
        if (colon == local.npos) {
            continue;
        }
        const auto port = std::string_view(local).substr(colon + 1);
        auto host = std::string_view(local).substr(0, colon);
        if (host.starts_with('[') && host.ends_with(']')) {
            host.remove_prefix(1);
            host.remove_suffix(1);
        }
        hub |= port == "1512";
        forbidden_adc |= port == "1511";
        public_node |= port == "4278" && host != "127.0.0.1" && host != "::1";
        apache |= port == "7278";
    }
    return {{"hub_adcs_1512", hub ? "PASS" : "FAIL"}, {"no_adc_1511", forbidden_adc ? "FAIL" : "PASS"},
            {"node_4278_loopback_only", public_node ? "FAIL" : "PASS"}, {"apache_7278", apache ? "PRESENT" : "DISABLED"}};
}

} // namespace dc24h::stage4
