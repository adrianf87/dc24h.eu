#include "internal.hpp"

namespace dc24h::api {
using namespace accounts;
using namespace accounts_detail;

AccountHandler hublist_handler(std::shared_ptr<configuration::Hublist> config,
    database::Options options, RegistrationStatusProvider status) {
    return [config = std::move(config), options = std::move(options), status = std::move(status)](const Request& request) {
        const auto result = [&] {
            const auto s = config->get();
            const auto boolean = [](bool value) { return value ? "true" : "false"; };
            const auto append_array = [](std::string& out, std::string_view value) {
                if (!out.ends_with('[')) { out += ','; }
                out += json_string(value);
            };
            std::string json = "{\"editable\":" + std::string(boolean(config->editable())) +
                ",\"enabled\":" + boolean(s->enabled) + ",\"ping_enabled\":" + boolean(s->ping_enabled) +
                ",\"register_on_startup\":" + boolean(s->register_on_startup) +
                ",\"registration_interval\":" + std::to_string(s->registration_interval) +
                ",\"max_entries\":" + std::to_string(s->max_entries) +
                ",\"address\":" + json_string(s->address) + ",\"website\":" + json_string(s->website) +
                ",\"network\":" + json_string(s->network) + ",\"owner\":" + json_string(s->owner) + ",\"targets\":[";
            for (const auto& target : s->targets()) { append_array(json, target); }
            json += "],\"entries\":[";
            for (std::size_t i = 0; i < s->max_entries; ++i) {
                const auto& entry = s->entries[i];
                if (!json.ends_with('[')) { json += ','; }
                if (!entry) {
                    json += "null";
                    continue;
                }
                json += "{\"address\":" + json_string(entry->address) +
                    ",\"port\":" + (entry->port.empty() ? "null" : std::to_string(entry->port_number())) +
                    ",\"target\":" + (entry->complete() ? json_string(entry->target()) : "null") + '}';
            }
            json += "],\"published\":[";
            for (std::size_t i = 0; i < hublist::publish_fields.size(); ++i) {
                if (s->sends(static_cast<hublist::Field>(i))) { append_array(json, hublist::publish_fields[i]); }
            }
            json += "],\"registration\":";
            const auto last = status ? status() : nullptr;
            if (last && last->settings == s) {
                json += "{\"attempted_at\":" + std::to_string(last->attempted_at) + ",\"attempts\":[";
                for (const auto& attempt : last->attempts) {
                    if (!json.ends_with('[')) { json += ','; }
                    json += "{\"target\":" + json_string(attempt.target) + ",\"outcome\":" + json_string(attempt.outcome) + "}";
                }
                json += "]}";
            } else { json += "null"; }
            return response(200, json + '}');
        };
        try {
            const bool local = request.target == hublist_path || request.target == hublist_entry_path ||
                request.target == hublist_limit_path;
            const bool entry = request.target == hublist_entry_path || request.target == stage4_hublist_entry_path;
            const bool limit = request.target == hublist_limit_path || request.target == stage4_hublist_limit_path;
            if (request.target == hublist_path && request.method == "GET") { return result(); }
            if (request.method != "POST") { throw HttpError{405,"method_not_allowed"}; }
            if (!local && !options.enabled) { throw HttpError{404,"not_found"}; }
            Fields fields;
            form(request.body, fields, 12);
            if (request.target == stage4_hublist_status_path) {
                fields.exact({"session_digest"});
                database::Connection connection(options);
                (void)stage4_actor(connection, fields.get("session_digest"), stage4_now());
                return result();
            }
            if (!config->editable()) { throw HttpError{403,"forbidden"}; }
            const bool replace_targets = fields.values.contains("targets");
            if (entry) {
                if (local) { fields.exact({"action","slot","field","value"}); }
                else { fields.exact({"action","slot","field","value","session_digest"}); }
            } else if (limit) {
                if (local) { fields.exact({"max_entries"}); }
                else { fields.exact({"max_entries","session_digest"}); }
            } else if (local) {
                fields.exact({"enabled","ping_enabled","register_on_startup","registration_interval","targets",
                    "address","website","network","owner","published"});
            } else if (replace_targets) {
                fields.exact({"enabled","ping_enabled","register_on_startup","registration_interval","targets",
                    "address","website","network","owner","published","session_digest"});
            } else {
                fields.exact({"enabled","ping_enabled","register_on_startup","registration_interval",
                    "address","website","network","owner","published","session_digest"});
            }
            const auto change = [&](hublist::Settings& proposed) {
                if (entry) {
                    if (!hublist::edit_entry(proposed, fields.get("action"), fields.get("slot"),
                                             fields.get("field"), fields.get("value"))) {
                        throw HttpError{409,"stale"};
                    }
                    return;
                }
                if (limit) {
                    hublist::apply_setting(proposed, "hublist", "max_entries", fields.get("max_entries"));
                    return;
                }
                for (const auto* key : {"enabled","ping_enabled","register_on_startup","registration_interval"}) {
                    hublist::apply_setting(proposed, "hublist", key, fields.get(key));
                }
                if (replace_targets) { hublist::apply_setting(proposed, "hublist", "targets", fields.get("targets")); }
                for (const auto* key : {"address","website","network","owner"}) {
                    hublist::apply_setting(proposed, "hublist.identity", key, fields.get(key));
                }
                hublist::set_published(proposed, fields.get("published"));
            };
            if (local) {
                config->edit(change);
                return result();
            }
            database::Connection connection(options);
            const auto at = stage4_now();
            const auto actor = stage4_actor(connection, fields.get("session_digest"), at);
            if (actor.role != Role::owner) { throw HttpError{403,"forbidden"}; }
            audit::Repository audit(connection);
            const auto event = audit.begin_configuration("configuration.write", actor.account.id, at / 1000);
            try { config->edit(change); }
            catch (const configuration::WriteOutcomeUnknown&) { throw; }
            catch (...) {
                audit.finish_configuration(event, actor.account.id, false);
                throw;
            }
            try { audit.finish_configuration(event, actor.account.id, true); }
            catch (...) { throw configuration::WriteOutcomeUnknown(); }
            return result();
        } catch (const HttpError& error) { return response(error.status, "{\"error\":" + json_string(error.key) + "}"); }
          catch (const hublist::EntryLimitInUse&) { return response(409, "{\"error\":\"hublist_limit_in_use\"}"); }
          catch (const std::invalid_argument&) { return response(400, "{\"error\":\"invalid_input\"}"); }
          catch (const configuration::StaleReview&) { return response(409, "{\"error\":\"stale\"}"); }
          catch (const configuration::WriteOutcomeUnknown&) { return response(503, "{\"error\":\"outcome_unknown\"}"); }
          catch (...) { return response(503, "{\"error\":\"unavailable\"}"); }
    };
}

} // namespace dc24h::api
