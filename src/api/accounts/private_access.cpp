#include "internal.hpp"

namespace dc24h::api::accounts_detail {

std::string issue_access(const Request& request, admin::AccessGate& gate, security::RolePolicy roles) {
    Fields fields;
    form(request.body, fields);
    auto issued = [&] {
        if (fields.values.contains("account_name")) {
            fields.exact({"account_name", "proof"});
            auto name = accounts::AccountName::create(fields.get("account_name"));
            if (!name) { bad(); }
            return gate.issue(*name, fields.get("proof"));
        }
        fields.exact({"actor_id", "proof"});
        return gate.issue(number(fields.get("actor_id")), fields.get("proof"));
    }();
    struct ScrubGrant {
        admin::IssuedAccess& value;
        ~ScrubGrant() {
            OPENSSL_cleanse(value.grant.data(), value.grant.size());
            OPENSSL_cleanse(value.session.data(), value.session.size());
            OPENSSL_cleanse(value.csrf.data(), value.csrf.size());
        }
    } scrub{issued};
    const auto role = accounts::parse_role(issued.role);
    if (!role) { throw HttpError{503, "account_unavailable"}; }
    auto body = access_json(issued, *role, roles);
    struct ScrubBody {
        std::string& value;
        ~ScrubBody() { OPENSSL_cleanse(value.data(), value.size()); }
    } clear{body};
    return response(200, body);
}

admin::AuthorizedAccess authorize_access(const Request& request, admin::AccessGate& gate) {
    if (request.admin_grant.empty()) { throw HttpError{401, "admin_grant_required"}; }
    const auto checked = gate.authorize(request.admin_grant, request.method, request.target,
        request.admin_session, request.admin_csrf);
    if (const auto* refusal = std::get_if<admin::GrantRefusal>(&checked)) {
        switch (*refusal) {
        case admin::GrantRefusal::missing: throw HttpError{401, "admin_grant_required"};
        case admin::GrantRefusal::forbidden: throw admin::Error(admin::ErrorKind::forbidden);
        case admin::GrantRefusal::not_found: throw admin::Error(admin::ErrorKind::not_found);
        case admin::GrantRefusal::unavailable: throw admin::Error(admin::ErrorKind::unavailable);
        case admin::GrantRefusal::outcome_unknown: throw admin::Error(admin::ErrorKind::outcome_unknown);
        case admin::GrantRefusal::csrf_required: throw HttpError{403, "csrf_required"};
        case admin::GrantRefusal::rate_limited: throw HttpError{429, "rate_limited"};
        }
    }
    return std::get<admin::AuthorizedAccess>(checked);
}

} // namespace dc24h::api::accounts_detail

namespace dc24h::api {
using namespace accounts_detail;

AccountHandler public_account_access_handler(database::Options options, security::RolePolicy roles) {
    return [gate = admin::AccessGate(std::move(options), roles), roles,
            next = std::chrono::steady_clock::time_point{}](const Request& request) mutable {
        try {
            if (request.method == "POST" && request.target == "/api/v1/admin/access") {
                const auto now = std::chrono::steady_clock::now();
                if (now < next) { throw HttpError{429, "rate_limited"}; }
                next = now + std::chrono::seconds(1);
                return issue_access(request, gate, roles);
            }
            if (request.method == "GET" && request.target == "/api/v1/management") {
                const auto accepted = authorize_access(request, gate);
                if (!request.body.empty()) { throw HttpError{400, "bad_request"}; }
                return management_json(accepted.role);
            }
            return response(404, R"({"error":"not_found"})");
        } catch (const HttpError& error) {
            return response(error.status, "{\"error\":" + json_string(error.key) + "}");
        } catch (const admin::Error& error) {
            const auto kind = error.kind();
            const unsigned status = kind == admin::ErrorKind::forbidden ? 403 : kind == admin::ErrorKind::stale ? 409 :
                kind == admin::ErrorKind::not_found ? 404 : kind == admin::ErrorKind::invalid_input ? 400 : 503;
            return response(status, kind == admin::ErrorKind::outcome_unknown ? R"({"error":"outcome_unknown"})" :
                R"({"error":"management_refused"})");
        } catch (const accounts::PasswordSecurityError& error) {
            return response(error.kind() == accounts::PasswordSecurityErrorKind::invalid_password ? 403 : 503,
                R"({"error":"authorization_unavailable"})");
        } catch (const accounts::RepositoryError& error) {
            return response(error.kind() == accounts::RepositoryErrorKind::duplicate ||
                error.kind() == accounts::RepositoryErrorKind::stale ? 409 : 503, R"({"error":"account_unavailable"})");
        } catch (const database::Error& error) {
            return response(503, error.outcome_unknown() ? R"({"error":"outcome_unknown"})" : R"({"error":"database_unavailable"})");
        } catch (...) {
            return response(503, R"({"error":"account_unavailable"})");
        }
    };
}
} // namespace dc24h::api
