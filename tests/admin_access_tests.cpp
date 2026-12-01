#include "dc24h/admin/access.hpp"
#include "dc24h/security/roles.hpp"

#include <cstdlib>
#include <iostream>
#include <string>
#include <string_view>

using namespace dc24h;

namespace {
int failures = 0;
void require(bool condition) {
    if (!condition) { ++failures; }
}
bool fact(accounts::Role role, std::string_view key, bool granted, bool implemented) {
    for (const auto& item : admin::permission_facts(role)) {
        if (item.key == key) { return item.granted == granted && item.implemented == implemented; }
    }
    return false;
}
}

int main() {
    using accounts::Role;
    require(admin::permission_facts(Role::administrator).size() == security::permission_catalog.size());
    require(admin::access_routes.size() == 12);
    require(fact(Role::administrator, "configuration.manage", true, true));
    require(fact(Role::administrator, "hub.manage", false, true));
    require(fact(Role::owner, "hub.manage", true, true));
    require(fact(Role::owner, "configuration.manage", true, true));
    require(fact(Role::registered, "accounts.password.change", true, true));
    require(fact(Role::registered, "accounts.manage", false, true));
    require(admin::route_allowed(Role::registered, "GET", "/api/v1/admin"));
    require(admin::route_allowed(Role::registered, "GET", "/api/v1/management"));
    require(admin::route_allowed(Role::operator_, "GET", "/api/v1/management"));
    require(!admin::route_allowed(Role::registered, "GET", "/api/v1/management?after=0"));
    require(admin::route_allowed(Role::registered, "POST", "/api/v1/management/authorize"));
    require(admin::route_allowed(Role::operator_, "POST", "/api/v1/management/authorize"));
    require(admin::route_allowed(Role::administrator, "POST", "/api/v1/management/authorize"));
    require(!admin::route_allowed(Role::owner, "POST", "/api/v1/management/authorize?operation=hub.start"));
    require(!admin::route_allowed(Role::owner, "POST", "/api/v1/management/authorize/extra"));
    require(!admin::route_allowed(Role::owner, "GET", "/api/v1/management/write"));
    require(admin::route_allowed(Role::administrator, "GET", "/api/v1/management/configuration"));
    require(admin::route_allowed(Role::administrator, "POST", "/api/v1/management/configuration"));
    require(admin::route_allowed(Role::owner, "GET", "/api/v1/management/configuration"));
    require(!admin::route_allowed(Role::operator_, "GET", "/api/v1/management/configuration"));
    require(!admin::route_allowed(Role::registered, "POST", "/api/v1/management/configuration"));
    for (const auto role : accounts::role_catalog) {
        const bool allowed = role == Role::administrator || role == Role::owner;
        require(fact(role, "configuration.manage", allowed, true));
        require(admin::route_allowed(role, "GET", "/api/v1/management/configuration") == allowed);
        require(admin::route_allowed(role, "POST", "/api/v1/management/configuration") == allowed);
        require(admin::route_allowed(role, "POST", "/api/v1/management/configuration/write") == allowed);
        require(admin::route_allowed(role, "POST", "/api/v1/management/configuration/restore") == allowed);
        require(!admin::route_allowed(role, "GET", "/api/v1/management/configuration/write"));
        require(!admin::route_allowed(role, "GET", "/api/v1/management/configuration/restore"));
    }
    require(!admin::route_allowed(Role::owner, "GET", "/api/v1/management/configuration?x=1"));
    require(!admin::route_allowed(Role::owner, "POST", "/api/v1/management/configuration/extra"));
    require(admin::route_allowed(Role::owner, "GET", "/api/v1/management/hub/status"));
    require(!admin::route_allowed(Role::administrator, "GET", "/api/v1/management/hub/status"));
    require(!admin::route_allowed(Role::owner, "POST", "/api/v1/management/hub/status"));
    require(!admin::route_allowed(Role::owner, "GET", "/api/v1/management/hub/status?unit=other.service"));
    for (const auto command : {"start","stop","restart"}) {
        const auto path=std::string("/api/v1/management/hub/")+command;
        require(admin::route_allowed(Role::owner,"POST",path));
        require(!admin::route_allowed(Role::administrator,"POST",path));
        require(!admin::route_allowed(Role::operator_,"POST",path));
        require(!admin::route_allowed(Role::owner,"GET",path));
        require(!admin::route_allowed(Role::owner,"POST",path+"?unit=other.service"));
    }
    require(!admin::route_allowed(Role::owner,"POST","/api/v1/management/hub/start/extra"));
    require(admin::catalog_allowed(Role::administrator, "configuration.manage"));
    require(!admin::catalog_allowed(Role::administrator, "hub.manage"));
    require(!admin::catalog_allowed(Role::operator_, "configuration.manage"));
    require(admin::catalog_allowed(Role::owner, "hub.manage"));
    require(admin::catalog_allowed(Role::owner, "configuration.manage"));
    require(!admin::catalog_allowed(Role::operator_, "roles.manage"));
    require(admin::catalog_allowed(Role::administrator, "accounts.manage"));
    require(admin::catalog_allowed(Role::administrator, "roles.manage"));
    require(admin::route_allowed(Role::registered, "POST", "/api/v1/accounts/1/password"));
    require(!admin::route_allowed(Role::registered, "GET", "/api/v1/accounts"));
    require(!admin::route_allowed(Role::registered, "GET", "/api/v1/accounts?staff_after=0"));
    require(!admin::route_allowed(Role::registered, "POST", "/api/v1/audit"));
    require(!admin::route_allowed(Role::operator_, "GET", "/api/v1/accounts?staff_after=0"));
    require(admin::route_allowed(Role::operator_, "GET", "/api/v1/bans"));
    require(admin::route_allowed(Role::operator_, "POST", "/api/v1/bans/9/revoke"));
    require(!admin::route_allowed(Role::moderator, "GET", "/api/v1/bans?state=active"));
    require(admin::route_allowed(Role::moderator, "POST", "/api/v1/audit"));
    require(admin::route_allowed(Role::administrator, "POST", "/api/v1/accounts/12/role"));
    require(admin::route_allowed(Role::administrator, "GET", "/api/v1/accounts?staff_after=0"));
    require(admin::route_allowed(Role::registered, "POST", "/api/v1/accounts/1/unknown"));
    require(!admin::route_allowed(Role::administrator, "GET", "/api/v1/status"));
    require(!admin::route_allowed(Role::administrator, "POST", "/api/v1/admin/access"));
    for (const auto& route : admin::access_routes) {
        require(route.permission != "configuration.manage" && route.permission != "hub.manage");
        require(admin::catalog_allowed(Role::owner, route.permission));
    }
    require(admin::catalog_allowed(Role::registered, ""));
    require(!admin::catalog_allowed(Role::operator_, "accounts.manage"));
    require(admin::catalog_allowed(Role::operator_, "users.ban+blocks.manage"));
    require(!admin::catalog_allowed(Role::moderator, "users.ban+blocks.manage"));
    require(admin::catalog_allowed(Role::registered, "accounts.password.change"));
    if (failures) {
        std::cerr << failures << " admin access checks failed\n";
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
