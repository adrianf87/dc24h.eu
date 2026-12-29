#include "dc24h/api/webadmin.hpp"
#include "../webadmin/audit.hpp"

namespace dc24h::api {

void set_hub_language(database::Connection& connection, std::uint64_t actor, configuration::HubProfile& profile,
    std::string_view code, std::string_view expected) {
    webadmin_detail::write_hub_setting(connection, actor, [&] { profile.set_language(code, expected); });
}

} // namespace dc24h::api
