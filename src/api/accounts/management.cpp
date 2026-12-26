#include "internal.hpp"

namespace dc24h::api::accounts_detail {
using namespace accounts;

std::string access_json(const admin::IssuedAccess& issued, accounts::Role role, security::RolePolicy roles) {
    std::string output = "{\"maintenance\":true,\"restart_required\":true,\"actor\":{\"id\":"+json_string(std::to_string(issued.id))+
        ",\"role\":"+json_string(issued.role)+",\"status\":"+json_string(issued.status)+"},\"expires_in\":600,\"grant\":"+json_string(issued.grant)+
        ",\"session\":"+json_string(issued.session)+",\"csrf\":"+json_string(issued.csrf)+",\"permissions\":[";
    for (const auto& fact : admin::permission_facts(role, roles)) {
        if (output.back() != '[') { output += ','; }
        output += "{\"key\":"+json_string(fact.key)+",\"granted\":"+(fact.granted?"true":"false")+",\"implemented\":"+(fact.implemented?"true":"false")+"}";
    }
    output += "],\"routes\":[";
    for (const auto& route : admin::access_routes) {
        if (output.back() != '[') { output += ','; }
        const bool allowed = admin::catalog_allowed(role, route.permission, roles);
        output += "{\"method\":"+json_string(route.method)+",\"path\":"+json_string(route.path)+",\"permission\":"+json_string(route.permission)+
            ",\"allowed\":"+(allowed?"true":"false")+"}";
    }
    return output+"]}";
}
std::string administration(const admin::Engine& engine) {
    const auto counters=engine.statistics();
    std::string output="{\"maintenance\":true,\"actions\":[";
    for(auto action:admin::action_catalog) {
        if(output.back()!='['){output+=',';}
        const bool owner=action==admin::Action::bootstrap_owner||action==admin::Action::transfer_owner;
        output+="{\"key\":"+json_string(admin::action_key(action))+",\"available\":"+(admin::available(action,engine.origin())?"true":"false")+
            ",\"local_owner_only\":"+(owner?"true":"false")+"}";
    }
    output+="],\"statistics\":{\"attempts\":"+json_string(std::to_string(counters.attempts))+
        ",\"succeeded\":"+json_string(std::to_string(counters.succeeded))+",\"refused\":"+json_string(std::to_string(counters.refused))+
        ",\"unavailable\":"+json_string(std::to_string(counters.unavailable))+",\"outcome_unknown\":"+json_string(std::to_string(counters.outcome_unknown))+"}}";
    return response(200,output);
}
std::string management_json(accounts::Role role) {
    struct Area { const char* key; const char* permission; bool implemented; };
    constexpr Area areas[]={
        {"accounts","accounts.manage",true},
        {"roles","roles.manage",true},
        {"bans","users.ban+blocks.manage",true},
        {"configuration","configuration.manage",true},
        {"hub","hub.manage",true},
    };
    std::string output="{\"schema\":2,\"maintenance\":true,\"restart_required\":true,\"areas\":[";
    for(const auto& area:areas){
        if(output.back()!='['){output+=',';}
        const bool allowed=admin::catalog_allowed(role,area.permission);
        output+="{\"key\":"+json_string(area.key)+",\"permission\":"+json_string(area.permission)+
            ",\"allowed\":"+(allowed?"true":"false")+",\"implemented\":"+(area.implemented?"true":"false")+"}";
    }
    return response(200,output+"]}");
}

void management_contract(accounts::Role role, std::string_view body) {
    Fields fields;form(body,fields);fields.exact({"operation"});
    const auto operation=fields.get("operation");
    const char* permission=nullptr;
    if(operation=="configuration.read"||operation=="configuration.validate"||operation=="configuration.write"||operation=="configuration.restore"){
        permission="configuration.manage";
    }else if(operation=="hub.status"||operation=="hub.start"||operation=="hub.stop"||operation=="hub.restart"){
        permission="hub.manage";
    }else{bad();}
    if(!admin::catalog_allowed(role,permission)){throw admin::Error(admin::ErrorKind::forbidden);}
    // Legacy authorization-only contract; actual operations use separately gated
    // exact routes. Never open a file or spawn a process here.
    throw HttpError{501,"not_implemented"};
}
std::string audit_page(const audit::Page& page) {
    std::string output="{\"maintenance\":true,\"restart_required\":true,\"events\":[";
    for(const auto& event:page.events){
        if(output.back()!='['){output+=',';}
        output+="{\"id\":"+json_string(std::to_string(event.id))+",\"occurred_at\":"+std::to_string(event.occurred_at)+
            ",\"action\":"+json_string(event.action)+",\"actor_id\":"+json_string(std::to_string(event.actor_id))+
            ",\"target_kind\":"+json_string(event.target_kind)+",\"target_id\":"+json_string(std::to_string(event.target_id))+
            ",\"outcome\":"+json_string(event.outcome)+"}";
    }
    return response(200,output+"],\"next_after\":"+(page.next_after?json_string(std::to_string(*page.next_after)):"null")+"}");
}

} // namespace dc24h::api::accounts_detail
