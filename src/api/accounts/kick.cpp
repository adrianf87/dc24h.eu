#include "internal.hpp"

namespace dc24h::api {
using namespace accounts;
using namespace accounts_detail;

AccountHandler stage4_kick_handler(database::Options options,std::string instance,LiveKick kick) {
    return [options=std::move(options),instance=std::move(instance),kick=std::move(kick),
            last=std::chrono::steady_clock::time_point{}](const Request& request) mutable {
        try {
            if(request.method!="POST"){throw HttpError{405,"method_not_allowed"};}
            Fields fields;form(request.body,fields);
            fields.exact({"session_digest","target_session","instance","reason","confirm"});
            if(fields.get("confirm")!="KICK"||fields.get("reason").size()>admin::max_kick_reason_bytes){bad();}
            if(fields.get("instance")!=instance){throw HttpError{409,"stale"};}
            const auto target=number(fields.get("target_session"));
            const auto at=std::chrono::steady_clock::now();
            if(last!=std::chrono::steady_clock::time_point{}&&at-last<std::chrono::seconds(1)){
                throw HttpError{429,"rate_limited"};
            }
            last=at;
            database::Connection connection(options);
            const auto actor=stage4_actor(connection,fields.get("session_digest"),stage4_now());
            const auto id=AccountId::from_value(actor.account.id);
            if(!id){throw HttpError{403,"forbidden"};}
            audit::Repository audit(connection);
            const auto event=audit.begin_kick(actor.account.id,target,bans::Directory::now());
            const auto result=kick({*id,actor.role},target,fields.get("reason"));
            if(!result){throw HttpError{503,"outcome_unknown"};}
            try{audit.finish_kick(event,actor.account.id,*result==admin::KickError::none);}
            catch(...){throw HttpError{503,"outcome_unknown"};}
            switch(*result){
                case admin::KickError::none:return response(200,"{\"kicked\":true}");
                case admin::KickError::forbidden:throw HttpError{403,"forbidden"};
                case admin::KickError::unavailable:throw HttpError{404,"not_found"};
                case admin::KickError::invalid_reason:bad();
                case admin::KickError::invalid_time:throw HttpError{409,"stale"};
                case admin::KickError::resources:throw HttpError{503,"unavailable"};
            }
        } catch(const HttpError& error){return response(error.status,"{\"error\":"+json_string(error.key)+"}");}
          catch(...){}
        return response(503,"{\"error\":\"unavailable\"}");
    };
}

} // namespace dc24h::api
