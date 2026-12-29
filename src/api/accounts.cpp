#include "accounts/internal.hpp"

namespace dc24h::api {
using namespace accounts;
using namespace accounts_detail;

AccountHandler account_handler(database::Options options,
#ifdef _WIN32
    security::RolePolicy roles, LocalHostAdministration host) {
#else
    std::shared_ptr<const configuration::Review> review, security::RolePolicy roles) {
#endif
    admin::AccessGate gate(options, roles);
    return [engine=admin::Engine(options,admin::Origin::maintenance_api,roles),gate=std::move(gate),
#ifdef _WIN32
        host=std::move(host),
#else
        audit_options=std::move(options),review=std::move(review),
#endif
        roles,next=std::chrono::steady_clock::time_point{}](const Request& request) mutable {
        bool written=false;
        const auto admit_post = [&] {
            const auto now = std::chrono::steady_clock::now();
            if (now < next) { throw HttpError{429,"rate_limited"}; }
            next = now + std::chrono::seconds(1);
        };
        try {
            if(request.target=="/api/v1/admin/access") {
                if(request.method!="POST"){throw HttpError{405,"method_not_allowed"};}
                admit_post();
                return issue_access(request, gate, roles);
            }
            const auto [actor, role] = authorize_access(request, gate);
            if (request.method == "POST") { admit_post(); }
#ifdef _WIN32
            if (request.target.starts_with("/api/v1/management/configuration") ||
                request.target.starts_with("/api/v1/management/hub/")) {
                if (!host) { throw HttpError{501,"not_implemented"}; }
                return host(request, actor, role);
            }
#else
            if(request.target=="/api/v1/management/configuration" || request.target=="/api/v1/management/configuration/write" ||
               request.target=="/api/v1/management/configuration/restore") {
                if (!review) { throw HttpError{501,"not_implemented"}; }
                if (request.target=="/api/v1/management/configuration") {
                    return configuration_review_request(request,*review,role);
                }
                return configuration_write_request(request,*review,audit_options,actor,role,written);
            }
            if(request.target=="/api/v1/management/hub/status") {
                return hub_status_request(request);
            }
            if(request.target=="/api/v1/management/hub/start"||
               request.target=="/api/v1/management/hub/stop"||
               request.target=="/api/v1/management/hub/restart") {
                return hub_action_request(request,audit_options,actor,written);
            }
#endif
            if (request.target == "/api/v1/management") {
                if (request.method != "GET") {
                    return response(405, "{\"error\":\"method_not_allowed\"}", request.method == "HEAD", "GET");
                }
                if (!request.body.empty()) { throw HttpError{400, "bad_request"}; }
                return management_json(role);
            }
            if (request.target == "/api/v1/management/authorize") {
                if (request.method != "POST") {
                    return response(405, "{\"error\":\"method_not_allowed\"}", request.method == "HEAD", "POST");
                }
                management_contract(role, request.body);
            }
            return serve(request,engine,actor,written);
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

} // namespace dc24h::api
