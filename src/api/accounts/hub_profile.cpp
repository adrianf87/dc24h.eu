#include "internal.hpp"
#include "../webadmin/audit.hpp"

namespace dc24h::api {
using namespace accounts;
using namespace accounts_detail;

namespace {
std::string role_welcome(const Request& request, configuration::HubProfile& profile, const database::Options& options) {
    if (!options.enabled) { throw HttpError{404, "not_found"}; }
    Fields fields;
    form(request.body, fields);
    const auto operation = fields.get("operation");
    const bool writing = operation == "hub.welcome.set";
    if (writing) {
        fields.exact({"operation", "session_digest", "role", "message", "expected"});
    } else {
        fields.exact({"operation", "session_digest", "role"});
        if (operation != "hub.welcome.get") { bad(); }
    }
    database::Connection connection(options);
    const auto actor = stage4_actor(connection, fields.get("session_digest"), stage4_now());
    if (!security::allows(actor.role, security::Permission::manage_configuration)) {
        throw HttpError{403, "forbidden"};
    }
    const auto role = accounts::parse_role(fields.get("role"));
    const auto index = role ? security::role_rank(*role) : std::nullopt;
    if (!index) { bad(); }
    std::shared_ptr<const hub::Profile> current;
    if (writing) {
        if (!profile.profile_editable()) { throw HttpError{403, "forbidden"}; }
        webadmin_detail::write_hub_setting(connection, actor.account.id, [&] {
            current = profile.set_role_welcome(*role, fields.get("message"), fields.get("expected"));
        });
    } else {
        current = profile.get();
    }
    const auto& message = current->role_welcomes[*index];
    return response(200, "{\"role\":" + json_string(accounts::role_key(*role)) +
        ",\"message\":" + (message ? json_string(*message) : "null") +
        ",\"editable\":" + (profile.profile_editable() ? "true}" : "false}"));
}
}

AccountHandler hub_profile_handler(std::shared_ptr<configuration::HubProfile> profile, database::Options options) {
    return [profile=std::move(profile), options=std::move(options)](const Request& request) {
        const bool language = request.target == stage4_hub_language_path;
        const bool welcome = request.target == stage4_hub_welcome_path;
        const bool full = request.target == hub_profile_path || request.target == stage4_hub_profile_path;
        const bool share = request.target == hub_share_limits_path || request.target == stage4_hub_share_limits_path;
        const bool capacity = request.target == hub_user_limits_path || request.target == stage4_hub_user_limits_path;
        const bool web = language || welcome || request.target == stage4_hub_name_path || request.target == stage4_hub_profile_path ||
            request.target == stage4_hub_share_limits_path || request.target == stage4_hub_user_limits_path;
        const bool editable = (full || share || capacity) ? profile->profile_editable() : profile->editable();
        const auto result = [&](const hub::Profile& current) {
            if (share) {
                return response(200, "{\"limits\":" + share_limits_json(current.share_limits) +
                    ",\"editable\":" + (editable ? "true}" : "false}"));
            }
            if (capacity) {
                const auto& limits = current.user_capacity.value();
                return response(200, "{\"limits\":" + user_capacity_json(limits) +
                    ",\"overrides\":" + user_capacity_overrides_json(limits) +
                    ",\"configuration\":" + user_capacity_configuration_json(limits) +
                    ",\"revision\":\"" + std::to_string(current.user_limit_revision) + "\"" +
                    ",\"editable\":" + (editable ? "true}" : "false}"));
            }
            return response(200, "{\"name\":" + json_string(current.name) +
                (full ? ",\"description\":" + json_string(current.description) + ",\"topic\":" +
                    json_string(current.topic) + ",\"bot_nickname\":" + json_string(current.bot_nickname) +
                    ",\"bot_description\":" + json_string(current.bot_description) +
                    ",\"send_user_info\":" + (current.send_user_info() ? "1" : "0") : std::string{}) +
                ",\"editable\":" + (editable ? "true}" : "false}"));
        };
        try {
            if (!web && request.method == "GET") { return result(*profile->get()); }
            if (request.method != "POST") { throw HttpError{405,"method_not_allowed"}; }
            if (welcome) { return role_welcome(request, *profile, options); }
            if (language) {
                if (!options.enabled) { throw HttpError{404,"not_found"}; }
                Fields fields;
                form(request.body, fields);
                const auto operation = fields.get("operation");
                const bool writing = operation == "hub.language.set";
                if (writing) { fields.exact({"operation","session_digest","code"}); }
                else {
                    fields.exact({"operation","session_digest"});
                    if (operation != "hub.language.get") { bad(); }
                }
                database::Connection connection(options);
                const auto actor = stage4_actor(connection, fields.get("session_digest"), stage4_now());
                if (!security::allows(actor.role, security::Permission::manage_configuration)) {
                    throw HttpError{403,"forbidden"};
                }
                if (writing) {
                    if (!profile->profile_editable()) { throw HttpError{403,"forbidden"}; }
                    set_hub_language(connection, actor.account.id, *profile, fields.get("code"));
                }
                const auto current = profile->get();
                const auto code = current->language_code();
                auto codes = profile->language_codes();
                if (std::ranges::find(codes, code) == codes.end()) { codes.emplace_back(code); }
                std::string available;
                for (const auto& entry : codes) {
                    if (!available.empty()) { available += ','; }
                    available += json_string(entry);
                }
                return response(200, "{\"code\":" + json_string(code) + ",\"available\":[" + available +
                    "],\"editable\":" + (profile->profile_editable() ? "true}" : "false}"));
            }
            if (!editable) { throw HttpError{403,"forbidden"}; }
            if (web && !options.enabled) { throw HttpError{404,"not_found"}; }
            Fields fields;
            form(request.body, fields);
            std::optional<bool> send_user_info;
            if (full) {
                const auto setting = fields.values.extract(hub::send_user_info_key);
                if (!setting.empty()) {
                    send_user_info = hub::parse_send_user_info(setting.mapped());
                    if (!send_user_info) { bad(); }
                }
            }
            std::optional<std::string> expected_override_text;
            if (capacity) {
                auto expected = fields.values.extract("expected_override");
                if (!expected.empty()) { expected_override_text = std::move(expected.mapped()); }
            }
            const bool update_bot = full && (fields.values.contains("bot_nickname") || fields.values.contains("bot_description"));
            if (web && share) { fields.exact({"session_digest","scope","min_share","max_share"}); }
            else if (share) { fields.exact({"scope","min_share","max_share"}); }
            else if (web && capacity) { fields.exact({"session_digest","scope","max_users"}); }
            else if (capacity) { fields.exact({"scope","max_users"}); }
            else if (web && update_bot) { fields.exact({"session_digest","name","description","topic","bot_nickname","bot_description"}); }
            else if (web && full) { fields.exact({"session_digest","name","description","topic"}); }
            else if (web) { fields.exact({"session_digest","name"}); }
            else if (update_bot) { fields.exact({"name","description","topic","bot_nickname","bot_description"}); }
            else if (full) { fields.exact({"name","description","topic"}); }
            else { fields.exact({"name"}); }
            auto proposed = *profile->get();
            std::optional<std::size_t> rank;
            if (share || capacity) {
                const auto scope = fields.get("scope");
                if (scope != "global") {
                    const auto role = accounts::parse_role(scope);
                    if (!role) { bad(); }
                    rank = security::role_rank(*role);
                    if (!rank) { bad(); }
                }
            }
            const users::UserCapacityKey capacity_key{rank};
            const auto select_range = [&](users::ShareLimits& limits) -> users::ShareRange& {
                return rank ? limits.by_rank[*rank] : limits.global;
            };
            std::optional<std::size_t> maximum_users;
            std::optional<std::size_t> expected_override;
            users::ShareRange share_range;
            if (share) {
                share_range = {users::parse_share_size(fields.get("min_share")), users::parse_share_size(fields.get("max_share"))};
                select_range(proposed.share_limits) = share_range;
                if (!proposed.share_limits.valid()) { throw std::invalid_argument("Invalid share limit range"); }
            } else if (capacity) {
                maximum_users = capacity_key.parse_override(fields.get("max_users"));
                if (expected_override_text) { expected_override = capacity_key.parse_override(*expected_override_text); }
            } else {
                proposed.name = fields.get("name");
            }
            if (full) {
                proposed.description = fields.get("description");
                proposed.topic = fields.get("topic");
            }
            if (update_bot) {
                proposed.bot_nickname = fields.get("bot_nickname");
                proposed.bot_description = fields.get("bot_description");
            }
            if (!hub::valid_profile(proposed)) { bad(); }
            const auto update = [&] {
                return profile->edit([&](auto& current) {
                    if (share) { select_range(current.share_limits) = share_range; return; }
                    if (capacity) {
                        auto& limits = current.user_capacity.value();
                        if (expected_override_text && capacity_key.limit(limits).saved != expected_override) {
                            throw configuration::StaleReview();
                        }
                        capacity_key.set(limits, maximum_users);
                        return;
                    }
                    current.name = std::move(proposed.name);
                    if (full) {
                        current.description = std::move(proposed.description);
                        current.topic = std::move(proposed.topic);
                        if (send_user_info) { current.saved_send_user_info = send_user_info; }
                    }
                    if (update_bot) {
                        current.bot_nickname = std::move(proposed.bot_nickname);
                        current.bot_description = std::move(proposed.bot_description);
                    }
                });
            };
            if (!web) {
                return result(*update());
            }

            database::Connection connection(options);
            const auto at = stage4_now();
            const auto actor = stage4_actor(connection, fields.get("session_digest"), at);
            if (!security::allows(actor.role, security::Permission::manage_configuration)) {
                throw HttpError{403,"forbidden"};
            }
            audit::Repository audit(connection);
            const auto event = audit.begin_configuration("configuration.write", actor.account.id, at / 1000);
            std::shared_ptr<const hub::Profile> updated;
            try { updated = update(); }
            catch (const configuration::WriteOutcomeUnknown&) { throw; }
            catch (...) {
                audit.finish_configuration(event, actor.account.id, false);
                throw;
            }
            try { audit.finish_configuration(event, actor.account.id, true); }
            catch (...) { throw configuration::WriteOutcomeUnknown(); }
            return result(*updated);
        } catch (const HttpError& error) { return response(error.status, "{\"error\":" + json_string(error.key) + "}"); }
          catch (const configuration::StaleReview&) { return response(409, "{\"error\":\"stale\"}"); }
          catch (const configuration::WriteOutcomeUnknown&) { return response(503, "{\"error\":\"outcome_unknown\"}"); }
          catch (const std::invalid_argument&) {
            if (language || welcome) { return response(400, "{\"error\":\"invalid_input\"}"); }
            if (share) { return response(400, "{\"error\":\"invalid_share_limits\"}"); }
            if (capacity) { return response(400, "{\"error\":\"invalid_user_limits\"}"); }
          }
          catch (...) {}
        return response(503, "{\"error\":\"unavailable\"}");
    };
}

} // namespace dc24h::api
