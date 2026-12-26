#include "internal.hpp"

namespace dc24h::api::accounts_detail {
using namespace accounts;

void require_grant_actor(std::uint64_t actor, std::uint64_t proof_actor) {
    if (actor != proof_actor) { throw admin::Error(admin::ErrorKind::forbidden); }
}

std::string serve(const Request& request, admin::Engine& engine, std::uint64_t actor, bool& written) {
    if(request.target=="/api/v1/audit"){
        if(request.method!="POST"){throw HttpError{405,"method_not_allowed"};}
        Fields fields;form(request.body,fields);fields.exact({"actor_id","proof","after"});
        require_grant_actor(actor, number(fields.get("actor_id")));
        return audit_page(engine.audit_list(actor,fields.get("proof"),number(fields.get("after"),true)));
    }
    if(request.target.starts_with("/api/v1/bans")){return serve_bans(request,engine,actor,written);}
    if(request.target=="/api/v1/admin") {
        if(request.method!="GET"){throw HttpError{405,"method_not_allowed"};}
        return administration(engine);
    }
    if(!request.target.starts_with("/api/v1/accounts")){throw HttpError{404,"not_found"};}
    constexpr std::string_view root="/api/v1/accounts";
    std::string_view tail(request.target);tail.remove_prefix(root.size());
    if(request.method!="GET"&&request.method!="POST"){throw HttpError{405,"method_not_allowed"};}
    std::uint64_t after=0; bool staff = false;
    if(request.method=="GET"&&tail.starts_with("?after=")){after=number(tail.substr(7),true);tail={};}
    if(request.method=="GET"&&tail.starts_with("?staff_after=")){after=number(tail.substr(13),true);tail={};staff=true;}
    if(!tail.empty()&&tail.front()!='/'){throw HttpError{404,"not_found"};}
    if(request.method=="GET") {
        if(tail.empty()) {
            auto page=engine.list(after,staff);const bool more=page.size()>25;if(more){page.pop_back();}
            std::string output="{\"accounts\":[";
            for(const auto& value:page){if(output.back()!='['){output+=',';}output+=json(value);}
            return response(200,output+"],\"maintenance\":true,\"staff_only\":"+(staff?"true":"false")+",\"next_after\":"+
                (more?json_string(std::to_string(page.back().account.id().value())):"null")+"}");
        }
        return response(200,"{\"account\":"+json(engine.account(number(tail.substr(1))))+",\"maintenance\":true}");
    }
    Fields fields;form(request.body,fields);
    const auto now=std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    admin::Command command;command.time=now;command.proof=fields.get("proof");
    if(tail.empty()) {
        fields.exact({"actor_id","proof","name","password"});
        command.action=admin::Action::create;
        command.name=fields.get("name");command.password=fields.get("password");
    } else {
        tail.remove_prefix(1);const auto slash=tail.find('/');if(slash==std::string_view::npos){bad();}
        command.target.id=number(tail.substr(0,slash));const auto action=tail.substr(slash+1);
        const auto parsed=admin::parse_action("accounts."+std::string(action));
        if(!parsed||*parsed==admin::Action::create){throw HttpError{404,"not_found"};}command.action=*parsed;
        if(action=="password"){fields.exact({"revision","proof","password"});}
        else if(action=="reset"){fields.exact({"revision","actor_id","proof","password"});}
        else if(action=="role"){fields.exact({"revision","actor_id","proof","role"});}
        else{fields.exact({"revision","actor_id","proof"});}
        command.target.revision=number(fields.get("revision"));
        if(action=="password"||action=="reset"){command.password=fields.get("password");}
        if(action=="role"){const auto role=parse_role(fields.get("role"));if(!role){bad();}command.role=*role;}
    }
    if (command.action == admin::Action::password) {
        require_grant_actor(actor, command.target.id);
    } else {
        require_grant_actor(actor, number(fields.get("actor_id")));
        command.actor.id = actor;
    }
    const auto result=engine.execute(command);written=true;const auto& updated=std::get<StoredAccount>(result);
    return response(200,"{\"account\":"+json(updated)+",\"maintenance\":true}");
}

} // namespace dc24h::api::accounts_detail
