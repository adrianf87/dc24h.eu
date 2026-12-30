#include "internal.hpp"
#include "dc24h/admin/moderation_reason.hpp"

namespace dc24h::api::accounts_detail {
using namespace accounts;

std::string stage4_admin(const Request& request, const database::Options& options, admin::Engine& engine, bool& written) {
    if (request.method != "POST") { throw HttpError{405,"method_not_allowed"}; }
    Fields fields;
    form(request.body, fields, 12, max_stage4_admin_form_bytes);
    const auto operation = fields.get("operation");
    database::Connection connection(options);
    if (operation == "appeals.public") { return public_appeal(fields,connection,written); }
    const auto now = stage4_now();
    const auto actor = stage4_actor(connection, fields.get("session_digest"), now,
        operation != "accounts.password" && operation != "audit.list" && !operation.starts_with("kicks.") &&
        !operation.starts_with("my."));
    if (operation == "kicks.list" || operation == "kicks.detail" || operation == "kicks.operation") {
        return kick_history(fields, connection, actor);
    }
    if (operation.starts_with("cases.") || operation.starts_with("my.")) {
        return moderation_cases(fields, connection, actor, written);
    }
    if (operation.starts_with("restrictions.") || operation.starts_with("duties.") ||
        operation.starts_with("exceptions.") || operation.starts_with("redirects.") ||
        operation == "bans.reviews" || operation == "bans.review.set") {
        return moderation_controls(fields, connection, actor, written);
    }
    if (operation.starts_with("bans.") && operation != "bans.create" && operation != "bans.revoke" &&
        operation != "bans.list" && operation != "bans.operation") {
        return ban_decisions(fields, connection, actor, written);
    }
    if (operation == "maxminddb.status") {
        fields.exact({"operation","session_digest"});
        return response(200, "{\"authorized\":true}");
    }
#ifdef _WIN32
    if (operation == "maintenance.status" || operation == "maintenance.write") {
        fields.exact({"operation","session_digest"});
        if (operation == "maintenance.write" && actor.role != Role::owner) { throw HttpError{403,"forbidden"}; }
        return response(200, "{\"authorized\":true}");
    }
#endif
#ifndef _WIN32
    if (operation == "maxminddb.install") {
        fields.exact({"operation","session_digest"});
        if (actor.role != Role::owner) { throw HttpError{403,"forbidden"}; }
        return response(200, "{\"authorized\":true}");
    }
    if (operation == "certificates.status") {
        fields.exact({"operation","session_digest"});
        return response(200, certificate_control("status\n", false));
    }
    if (operation == "certificates.set") { return stage4_certificate_selection(fields, connection, actor); }
#endif
    const auto require = [&](security::Permission permission) {
        if (!security::allows(actor.role, permission)) { throw HttpError{403,"forbidden"}; }
    };
    if (operation == "bans.operation") {
        require(security::Permission::ban_users);
        require(security::Permission::manage_blocks);
        fields.exact({"operation","session_digest","operation_id"});
        const auto id = fields.get("operation_id");
        if (!admin::moderation_operation_id(id)) { bad(); }
        const auto record = bans::Service(connection).request_result(actor.account.id, {id, {}});
        if (!record) { throw HttpError{404,"not_found"}; }
        return ban_write_response(*record);
    }
    if (operation == "session.idle.get" || operation == "session.idle.set") {
        require(security::Permission::manage_configuration);
        if (operation == "session.idle.set") {
            fields.exact({"operation","session_digest","seconds"});
            set_session_idle_seconds(connection, actor.account.id, fields.get("seconds"));
        } else {
            fields.exact({"operation","session_digest"});
        }
        return response(200, "{\"seconds\":" + session_idle_seconds(connection) + "}");
    }
    if (operation == "accounts.password") {
        require(security::Permission::change_own_password);
        fields.exact({"operation","session_digest","password"});
        admin::Command command;
        command.action = admin::Action::password;
        command.target = actor.account;
        command.password = fields.get("password");
        command.time = now / 1000;
        (void)engine.execute(command);
        written = true;
        return response(200, "{\"changed\":true}");
    }
    if (operation == "management" || operation == "admin") {
        fields.exact({"operation","session_digest"});
        return operation == "management" ? management_json(actor.role) : administration(engine);
    }
    if (operation == "audit.list") {
        fields.exact({"operation","session_digest","after"});
        return audit_page(engine.audit_list(actor.account.id, {},
            number(fields.get("after"),true), actor.account.revision));
    }
    if (operation == "accounts.list" || operation == "accounts.staff" || operation == "accounts.detail" || operation == "bans.list") {
        Request read;
        read.method = "GET";
        bool read_written = false;
        if (operation == "bans.list") {
            require(security::Permission::ban_users);
            fields.exact({"operation","session_digest","after","state"});
            const auto state = fields.get("state");
            if (!bans::parse_filter(state)) { bad(); }
            read.target = "/api/v1/bans?after=" + std::to_string(number(fields.get("after"),true)) + "&state=" + std::string(state);
        } else {
            require(security::Permission::manage_accounts);
            if (operation == "accounts.detail") {
                fields.exact({"operation","session_digest","id"});
                read.target = "/api/v1/accounts/" + std::to_string(number(fields.get("id")));
            } else {
                fields.exact({"operation","session_digest","after"});
                read.target = operation == "accounts.staff" ? "/api/v1/accounts?staff_after=" : "/api/v1/accounts?after=";
                read.target += std::to_string(number(fields.get("after"),true));
            }
        }
        return serve(read, engine, actor.account.id, read_written);
    }

    const auto action = admin::parse_action(operation);
    if (!action || *action == admin::Action::password || !admin::available(*action, engine.origin())) {
        throw HttpError{404,"not_found"};
    }
    admin::Command command;
    command.action = *action;
    command.actor = actor.account;
    command.time = now / 1000;
    if (*action == admin::Action::ban_create || *action == admin::Action::ban_revoke) {
        require(security::Permission::ban_users);
        require(security::Permission::manage_blocks);
        std::string intent;
        std::optional<std::string> canonical;
        const bool tracked = fields.values.contains("operation_id");
        if (tracked && !admin::moderation_operation_id(fields.get("operation_id"))) { bad(); }
        if (*action == admin::Action::ban_create) {
            if (tracked) { fields.exact({"operation","session_digest","kind","subject","reason","expiry","operation_id"}); }
            else { fields.exact({"operation","session_digest","kind","subject","reason","expiry"}); }
            const auto kind = bans::parse_kind(fields.get("kind"));
            if (!kind) { bad(); }
            command.ban_kind = *kind;
            command.subject = fields.get("subject");
            command.reason = fields.get("reason");
            const auto expiry = fields.get("expiry");
            if (expiry.starts_with("duration:")) { command.duration_seconds = number(expiry.substr(9)); }
            else if (expiry.starts_with("until:")) { command.expires_at = static_cast<bans::Timestamp>(number(expiry.substr(6))); }
            else if (expiry != "permanent") { bad(); }
            if (tracked) {
                canonical = bans::canonical_subject(*kind, command.subject);
                if (!canonical) { bad(); }
                command.subject = *canonical;
                intent = "create\n" + std::string(bans::kind_key(*kind)) + "\n" + *canonical + "\n" +
                    std::string(expiry) + "\n" + std::string(command.reason);
            }
        } else {
            if (tracked) { fields.exact({"operation","session_digest","id","revision","operation_id"}); }
            else { fields.exact({"operation","session_digest","id","revision"}); }
            command.target = {number(fields.get("id")),number(fields.get("revision"))};
            if (tracked) {
                intent = "revoke\n" + std::to_string(command.target.id) + "\n" + std::to_string(command.target.revision);
            }
        }
        if (tracked) { command.ban_request = {fields.get("operation_id"), intent}; }
        const auto result = engine.execute(command);
        written = true;
        return ban_write_response(std::get<bans::Record>(result));
    }
    require(security::Permission::manage_accounts);
    if (*action == admin::Action::create) {
        fields.exact({"operation","session_digest","name","password"});
        command.name = fields.get("name");
        command.password = fields.get("password");
    } else {
        command.target = {number(fields.get("id")), number(fields.get("revision"))};
        if (*action == admin::Action::reset) {
            fields.exact({"operation","session_digest","id","revision","password"});
            command.password = fields.get("password");
        } else if (*action == admin::Action::role) {
            require(security::Permission::manage_roles);
            fields.exact({"operation","session_digest","id","revision","role"});
            const auto role = parse_role(fields.get("role"));
            if (!role || *role == Role::owner || !account_role(*role)) { bad(); }
            command.role = *role;
        } else {
            fields.exact({"operation","session_digest","id","revision"});
        }
    }
    const auto result = engine.execute(command);
    written = true;
    return response(200,"{\"account\":"+json(std::get<StoredAccount>(result))+",\"maintenance\":true}");
}

} // namespace dc24h::api::accounts_detail
