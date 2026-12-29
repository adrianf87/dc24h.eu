#pragma once

#include "dc24h/api/server.hpp"
#include "dc24h/database/database.hpp"

#include <string_view>

namespace dc24h::windows::maintenance {
inline std::string_view audit_action(std::string_view operation) noexcept {
    if (operation == "service.start") { return "hub.start"; }
    if (operation == "service.stop") { return "hub.stop"; }
    if (operation == "service.restart") { return "hub.restart"; }
    if (operation == "configuration.restore") { return "configuration.restore"; }
    if (operation == "configuration.write" || operation == "certificates.set" || operation == "renewal.enable" ||
        operation == "renewal.disable" || operation == "renewal.run") { return "configuration.write"; }
    return {};
}

api::AccountHandler audit_handler(database::Options options);
} // namespace dc24h::windows::maintenance
