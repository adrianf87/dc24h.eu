#include "internal.hpp"

namespace dc24h::api::accounts_detail {
using namespace accounts;

std::string serve_bans(const Request& request, admin::Engine& engine, std::uint64_t actor, bool& written) {
    std::string_view tail(request.target);tail.remove_prefix(std::string_view("/api/v1/bans").size());
    if(request.method=="GET"){
        std::uint64_t after{};auto filter=bans::Filter::all;
        if(!tail.empty()){
            if(tail.front()!='?'){throw HttpError{404,"not_found"};}tail.remove_prefix(1);if(tail.empty()){bad();}
            if(tail.starts_with("after=")){
                const auto end=tail.find('&');after=number(tail.substr(6,end==std::string_view::npos?end:end-6),true);
                if(end==std::string_view::npos){tail={};}else{tail.remove_prefix(end+1);if(tail.empty()){bad();}}
            }
            if(!tail.empty()){
                if(!tail.starts_with("state=")){bad();}const auto parsed=bans::parse_filter(tail.substr(6));if(!parsed){bad();}filter=*parsed;
            }
        }
        const auto now=bans::Directory::now();
        constexpr auto page_size=bans::Repository::page_size;
        auto rows=engine.bans_list(after,filter,now,page_size+1);
        const bool more=rows.size()>page_size;
        if(more){rows.pop_back();}
        std::string output="{\"maintenance\":true,\"restart_required\":false,\"observed_at\":"+std::to_string(now)+",\"bans\":[";
        for(const auto& r:rows){if(output.back()!='['){output+=',';}output+=ban_record_json(r);}
        return response(200,output+"],\"next_after\":"+(more?json_string(std::to_string(rows.back().id)):"null")+"}");
    }
    if(request.method!="POST"){throw HttpError{405,"method_not_allowed"};}
    Fields fields;form(request.body,fields);admin::Command command;command.time=bans::Directory::now();command.proof=fields.get("proof");
    if(tail.empty()){
        const bool duration=fields.values.contains("duration_seconds");
        if(duration){fields.exact({"actor_id","proof","kind","subject","reason","duration_seconds"});}
        else{fields.exact({"actor_id","proof","kind","subject","reason","expires_at"});}
        command.action=admin::Action::ban_create;
        const auto kind=bans::parse_kind(fields.get("kind"));if(!kind){bad();}command.ban_kind=*kind;command.subject=fields.get("subject");command.reason=fields.get("reason");
        if(duration){command.duration_seconds=number(fields.get("duration_seconds"));}
        else if(!fields.get("expires_at").empty()){command.expires_at=static_cast<bans::Timestamp>(number(fields.get("expires_at")));}
    }else{
        if(tail.front()!='/'||!tail.ends_with("/revoke")){throw HttpError{404,"not_found"};}
        fields.exact({"actor_id","proof","revision"});command.action=admin::Action::ban_revoke;
        command.target.id=number(tail.substr(1,tail.size()-8));command.target.revision=number(fields.get("revision"));
    }
    require_grant_actor(actor, number(fields.get("actor_id")));
    command.actor.id = actor;
    const auto result=engine.execute(command);written=true;
    return ban_write_response(std::get<bans::Record>(result));
}

} // namespace dc24h::api::accounts_detail
