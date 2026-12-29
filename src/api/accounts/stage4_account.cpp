#include "internal.hpp"

namespace dc24h::api {
using namespace accounts;
using namespace accounts_detail;

AccountHandler stage4_account_handler(database::Options options, security::RolePolicy roles) {
    // Equalize the expensive branch for unknown and ineligible identities.
    auto dummy = std::make_shared<accounts::detail::EncodedPassword>();
    accounts::detail::hash_password("stage4 dummy password proof", *dummy);
    auto engine = admin::Engine(options,admin::Origin::stage4_session,roles);
    return [options=std::move(options),dummy=std::move(dummy),engine=std::move(engine)](const Request& request) mutable {
#ifndef _WIN32
        if (request.target == webadmin_host_path) {
            try { return webadmin_host(request, options); }
            catch (const HttpError& error) { return response(error.status, "{\"error\":" + json_string(error.key) + "}"); }
            catch (const database::Error& error) {
                return response(503, error.outcome_unknown() ? "{\"error\":\"outcome_unknown\"}" : "{\"error\":\"unavailable\"}");
            }
            catch (...) { return response(503, "{\"error\":\"unavailable\"}"); }
        }
        if (request.target == "/api/v1/stage4/tls/renewal") {
            try { return stage4_tls_renewal(request, options); }
            catch (const HttpError& error) { return response(error.status,"{\"error\":"+json_string(error.key)+"}"); }
            catch (...) { return response(503, "{\"error\":\"tls_unavailable\"}"); }
        }
#endif
        if (request.target == "/api/v1/stage4/admin") {
            bool written = false;
            try { return stage4_admin(request, options, engine, written); }
            catch (const HttpError& error) { return response(error.status,"{\"error\":"+json_string(error.key)+"}"); }
            catch (const admin::Error& error) {
                switch (error.kind()) {
                case admin::ErrorKind::invalid_input: return response(400,"{\"error\":\"invalid_input\"}");
                case admin::ErrorKind::forbidden: return response(403,"{\"error\":\"forbidden\"}");
                case admin::ErrorKind::stale: return response(409,"{\"error\":\"stale\"}");
                case admin::ErrorKind::not_found: return response(404,"{\"error\":\"not_found\"}");
                case admin::ErrorKind::outcome_unknown: return response(503,"{\"error\":\"outcome_unknown\"}");
                case admin::ErrorKind::approval_required: return response(409,"{\"error\":\"approval_required\"}");
                case admin::ErrorKind::ban_capacity: return response(409,"{\"error\":\"ban_capacity\"}");
                case admin::ErrorKind::operation_conflict: return response(409,"{\"error\":\"operation_conflict\"}");
                case admin::ErrorKind::unavailable: break;
                }
            }
            catch (...) {}
            return response(503, written ? "{\"error\":\"outcome_unknown\"}" : "{\"error\":\"unavailable\"}");
        }
        // The Stage IV account service is not the live ADC/ADCS hub. Expose
        // only bounded account-directory aggregates over the trusted private
        // C++ bearer socket; the Node gateway checks OTP session and role.
        if (request.target == "/api/v1/stage4/identity-summary") {
            if (request.method != "GET") { return response(405, "{\"error\":\"method_not_allowed\"}"); }
            try {
                database::Connection connection(options);
                auto count = [&](std::string_view query) {
                    const auto value = connection.scalar(std::string(query));
                    if (!value || value->empty() || value->find_first_not_of("0123456789") != std::string::npos)
                        { throw std::runtime_error("invalid_account_count"); }
                    return *value;
                };
                return response(200, "{\"schema\":1,\"source\":\"stage4-account-service\",\"accounts\":{"
                    "\"total\":" + count("SELECT COUNT(*) FROM dc24h_accounts") +
                    ",\"active\":" + count("SELECT COUNT(*) FROM dc24h_accounts WHERE status='active'") +
                    ",\"owners\":" + count("SELECT COUNT(*) FROM dc24h_accounts WHERE role='owner'") +
                    ",\"administrators\":" + count("SELECT COUNT(*) FROM dc24h_accounts WHERE role='administrator'") +
                    ",\"registered\":" + count("SELECT COUNT(*) FROM dc24h_accounts WHERE role='registered'") +
                    "},\"verified_emails\":" + count("SELECT COUNT(*) FROM dc24h_emails WHERE verified_at IS NOT NULL") + "}");
            } catch (...) { return response(503, "{\"error\":\"identity_summary_unavailable\"}"); }
        }
        if (request.method != "POST" || request.target != "/api/v1/admin/access") {
            return response(404, "{\"error\":\"not_found\"}");
        }
        try {
            using namespace accounts;
            Fields fields;
            form(request.body, fields);
            const auto action = fields.get("action");
            if (action == "recover") {
                fields.exact({"action","token","password"});
                try {
                    database::Connection connection(options);
                    AccountManagementService(connection).recover_password(fields.get("token"), fields.get("password"));
                    return response(200, "{\"changed\":true}");
                } catch (const ManagementError& error) {
                    switch (error.kind()) {
                    case ManagementErrorKind::invalid_input:
                    case ManagementErrorKind::unauthorized:
                    case ManagementErrorKind::stale: return response(403, "{\"error\":\"reset_refused\"}");
                    case ManagementErrorKind::invalid_password: return response(400, "{\"error\":\"password_refused\"}");
                    default: return response(503, "{\"error\":\"unavailable\"}");
                    }
                }
            }
            const auto proof = fields.get("proof");
            if (action == "prepare") {
                fields.exact({"action","account_name","proof"});
                if (!AccountName::create(fields.get("account_name"))) { bad(); }
                accounts::detail::EncodedPassword verifier;
                accounts::detail::hash_password(proof, verifier);
                std::string encoded(reinterpret_cast<const char*>(verifier.bytes.data()), verifier.bytes.size());
                struct Erase {
                    std::string& text;
                    ~Erase() { if (!text.empty()) { OPENSSL_cleanse(text.data(), text.size()); } }
                } erase_encoded{encoded};
                auto quoted = json_string(encoded);
                Erase erase_quoted{quoted};
                std::string body = "{\"verifier\":" + quoted + "}";
                Erase erase_body{body};
                auto http = response(200, body);
                return http;
            }
            database::Connection connection(options);
            AccountRepository repository(connection);
            if (action == "change") {
                fields.exact({"action","actor_id","revision","proof","password"});
                const auto id = AccountId::from_value(number(fields.get("actor_id")));
                if (!id) { bad(); }
                const auto account = repository.find_by_id(*id);
                if (!account || account->revision != number(fields.get("revision"))) {
                    return response(403, "{\"error\":\"proof_refused\"}");
                }
                const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                    std::chrono::system_clock::now().time_since_epoch()).count();
                (void)AccountManagementService(connection).change_password(*account, proof, fields.get("password"), now);
                return response(200, "{\"changed\":true}");
            }
            if (action != "prove") { bad(); }
            fields.exact({"action","account_name","proof"});
            const auto name = AccountName::create(fields.get("account_name"));
            if (!name) { bad(); }
            const auto account = repository.find_by_name(*name);
            const bool pending_owner = account &&
                account->account.role() == Role::owner && account->account.status() == Status::disabled &&
                connection.scalar("SELECT COUNT(*) FROM dc24h_emails WHERE account_id=? "
                    "AND initial_owner=1 AND verified_at IS NULL",
                    {std::to_string(account->account.id().value())}) == "1";
            if (!account || account->account.role() == Role::pinger ||
                (account->account.status() != Status::active && !pending_owner)) {
                const auto bytes = std::string_view(reinterpret_cast<const char*>(dummy->bytes.data()), dummy->bytes.size());
                (void)accounts::detail::verify_password(proof, bytes);
                return response(403, "{\"error\":\"proof_refused\"}");
            }
            if (PasswordSecurityService(connection).verify(account->account.id(), proof) != PasswordVerification::matched ||
                repository.find_by_id(account->account.id()) != account) {
                return response(403, "{\"error\":\"proof_refused\"}");
            }
            return response(200, "{\"account\":" + json(*account) + "}");
        } catch (const HttpError&) { return response(400, "{\"error\":\"invalid_input\"}"); }
        catch (const RegistrationError&) { return response(403, "{\"error\":\"proof_refused\"}"); }
        catch (const PasswordSecurityError&) { return response(403, "{\"error\":\"proof_refused\"}"); }
        catch (const ManagementError&) { return response(403, "{\"error\":\"proof_refused\"}"); }
        catch (const database::Error& error) {
            return response(503, error.outcome_unknown() ? "{\"error\":\"outcome_unknown\"}" : "{\"error\":\"unavailable\"}");
        }
        catch (...) { return response(503, "{\"error\":\"unavailable\"}"); }
    };
}

} // namespace dc24h::api
