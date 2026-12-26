#include "accounts/internal.hpp"

namespace dc24h::api {
using namespace accounts;
using namespace accounts_detail;

AccountHandler account_handler(database::Options options, std::shared_ptr<const configuration::Review> review, security::RolePolicy roles) {
    admin::AccessGate gate(options, roles);
    return [engine=admin::Engine(options,admin::Origin::maintenance_api,roles),audit_options=std::move(options),gate=std::move(gate),review=std::move(review),roles,next=std::chrono::steady_clock::time_point{}](const Request& request) mutable {
        bool written=false;
        try {
            if(request.method=="POST") {
                const auto now=std::chrono::steady_clock::now();if(now<next){throw HttpError{429,"rate_limited"};}
                next=now+std::chrono::seconds(1);
            }
            if(request.target=="/api/v1/admin/access") {
                if(request.method!="POST"){throw HttpError{405,"method_not_allowed"};}
                Fields fields;form(request.body,fields);
                std::uint64_t actor_id{};
                if(fields.values.contains("account_name")) {
                    fields.exact({"account_name","proof"});
                    auto name=AccountName::create(fields.get("account_name"));
                    if(!name){bad();}
                    database::Connection connection(audit_options);
                    auto named=AccountRepository(connection).find_by_name(*name);
                    // Never reveal whether an unknown name or non-staff account
                    // exists. Password proof follows in AccessGate::issue.
                    if(!named || (named->account.role()!=Role::owner &&
                                    named->account.role()!=Role::administrator)) {
                        throw admin::Error(admin::ErrorKind::forbidden);
                    }
                    actor_id=named->account.id().value();
                } else {
                    fields.exact({"actor_id","proof"});
                    actor_id=number(fields.get("actor_id"));
                }
                auto issued=gate.issue(actor_id,fields.get("proof"));
                const auto role=parse_role(issued.role);if(!role){throw HttpError{503,"account_unavailable"};}
                std::string body=access_json(issued, *role, roles);
                OPENSSL_cleanse(issued.grant.data(),issued.grant.size());issued.grant.clear();
                OPENSSL_cleanse(issued.csrf.data(),issued.csrf.size());issued.csrf.clear();
                OPENSSL_cleanse(issued.session.data(),issued.session.size());issued.session.clear();
                auto http=response(200,body);OPENSSL_cleanse(body.data(),body.size());
                return http;
            }
            if(request.admin_grant.empty()){throw HttpError{401,"admin_grant_required"};}
            switch(gate.authorize(request.admin_grant,request.method,request.target,request.admin_session,request.admin_csrf)) {
            case admin::GrantCheck::accepted: break;
            case admin::GrantCheck::missing: throw HttpError{401,"admin_grant_required"};
            case admin::GrantCheck::forbidden: throw admin::Error(admin::ErrorKind::forbidden);
            case admin::GrantCheck::not_found: throw admin::Error(admin::ErrorKind::not_found);
            case admin::GrantCheck::unavailable: throw admin::Error(admin::ErrorKind::unavailable);
            case admin::GrantCheck::outcome_unknown: throw admin::Error(admin::ErrorKind::outcome_unknown);
            case admin::GrantCheck::csrf_required: throw HttpError{403,"csrf_required"};
            case admin::GrantCheck::rate_limited: throw HttpError{429,"rate_limited"};
            }
            if(request.target=="/api/v1/management/configuration" || request.target=="/api/v1/management/configuration/write" ||
               request.target=="/api/v1/management/configuration/restore") {
                if (!review) { throw HttpError{501,"not_implemented"}; }
                const auto role=gate.actor_role(request.admin_grant);
                if (!role || !admin::catalog_allowed(*role,"configuration.manage")) {
                    throw admin::Error(admin::ErrorKind::forbidden);
                }
                if (request.target=="/api/v1/management/configuration") {
                    return configuration_review_request(request,*review,*role);
                }
                const auto actor=gate.authorized_actor(request.admin_grant);
                if (!actor) { throw admin::Error(admin::ErrorKind::forbidden); }
                return configuration_write_request(request,*review,audit_options,*actor,*role,written);
            }
            if(request.target=="/api/v1/management/hub/status") {
                return hub_status_request(request);
            }
            if(request.target=="/api/v1/management/hub/start"||
               request.target=="/api/v1/management/hub/stop"||
               request.target=="/api/v1/management/hub/restart") {
                const auto actor=gate.authorized_actor(request.admin_grant);
                if(!actor){throw admin::Error(admin::ErrorKind::forbidden);}
                return hub_action_request(request,audit_options,*actor,written);
            }
            if(request.target=="/api/v1/management"||request.target=="/api/v1/management/authorize"){
                const auto role=gate.actor_role(request.admin_grant);
                if(!role){throw admin::Error(admin::ErrorKind::forbidden);}
                if(request.target=="/api/v1/management/authorize"){
                    if(request.method!="POST"){return response(405,"{\"error\":\"method_not_allowed\"}",false,"POST");}
                    management_contract(*role,request.body);
                }
                if(request.method!="GET"){throw HttpError{405,"method_not_allowed"};}
                return management_json(*role);
            }
            return serve(request,engine,written);
        } catch(const HttpError& e){return response(e.status,"{\"error\":"+json_string(e.key)+"}");}
        catch(const configuration::IdleDisableRefused& e){
            return e.reason == configuration::IdleDisableAuthorization::forbidden
                ? response(403,"{\"error\":\"owner_required\"}")
                : response(400,"{\"error\":\"confirmation_required\"}");
        }
        catch(const configuration::StaleReview&){return response(409,"{\"error\":\"stale\"}");}
        catch(const configuration::WriteOutcomeUnknown&){return response(503,"{\"error\":\"outcome_unknown\"}");}
        catch(const admin::Error& e){
            const auto kind=e.kind();
            const unsigned status=kind==admin::ErrorKind::forbidden?403:kind==admin::ErrorKind::stale?409:kind==admin::ErrorKind::not_found?404:kind==admin::ErrorKind::invalid_input?400:503;
            return response(status,kind==admin::ErrorKind::outcome_unknown?"{\"error\":\"outcome_unknown\"}":"{\"error\":\"management_refused\"}");
        }
        catch(const ManagementError& e){return response(e.kind()==ManagementErrorKind::stale?409:e.kind()==ManagementErrorKind::unauthorized?403:400,"{\"error\":\"management_refused\"}");}
        catch(const RegistrationError& e){return response(e.kind()==RegistrationErrorKind::crypto||e.kind()==RegistrationErrorKind::schema?503:400,"{\"error\":\"invalid_registration\"}");}
        catch(const PasswordSecurityError& e){return response(e.kind()==PasswordSecurityErrorKind::invalid_password?403:503,"{\"error\":\"authorization_unavailable\"}");}
        catch(const RepositoryError& e){return response(e.kind()==RepositoryErrorKind::duplicate||e.kind()==RepositoryErrorKind::stale?409:503,"{\"error\":\"account_unavailable\"}");}
        catch(const database::Error& e){return response(503,e.outcome_unknown()?"{\"error\":\"outcome_unknown\"}":"{\"error\":\"database_unavailable\"}");}
        catch(...){return response(503,written?"{\"error\":\"outcome_unknown\"}":"{\"error\":\"account_unavailable\"}");}
    };
}

AccountHandler public_account_access_handler(database::Options options) {
    auto private_auth = account_handler(std::move(options));
    return [private_auth = std::move(private_auth)](const Request& request) mutable {
        // Exact method/path allowlist, deliberately narrower than the
        // maintenance API. Do not expose its write-capable dispatch here.
        if ((request.method == "POST" && request.target == "/api/v1/admin/access") ||
            (request.method == "GET" && request.target == "/api/v1/management")) {
            return private_auth(request);
        }
        return response(404, "{\"error\":\"not_found\"}");
    };
}

} // namespace dc24h::api
