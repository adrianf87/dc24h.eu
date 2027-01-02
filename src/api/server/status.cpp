#include "status.hpp"
#include "json.hpp"
#include "dc24h/version.hpp"

#include <openssl/rand.h>
#include <algorithm>
#include <array>
#include <chrono>

namespace dc24h::api {

std::string make_status_instance_id() {
    std::array<unsigned char, 16> random{};
    if (RAND_bytes(random.data(), static_cast<int>(random.size())) != 1) {
        return {};
    }
    constexpr char hex[] = "0123456789abcdef";
    std::string id;
    id.reserve(2 * random.size());
    for (const auto byte : random) {
        id += hex[byte >> 4];
        id += hex[byte & 15];
    }
    return id;
}

} // namespace dc24h::api

namespace dc24h::api::server_detail {

namespace {
std::string api_security_json(const ApiCounters& value) {
    return "{\"accept_rate_pauses\":" + std::to_string(value.rate_pauses) +
        ",\"accept_resource_pauses\":" + std::to_string(value.resource_pauses) +
        ",\"peer_uid_rejected\":" + std::to_string(value.uid_rejected) +
        ",\"capacity_rejected\":" + std::to_string(value.capacity_rejected) +
        ",\"pre_auth_evicted\":" + std::to_string(value.pre_auth_evicted) +
        ",\"pre_auth_timeouts\":" + std::to_string(value.pre_auth_timeouts) +
        ",\"authentication_rejected\":" + std::to_string(value.authentication_rejected) +
        ",\"worker_failures\":" + std::to_string(value.worker_failures) +
        ",\"worker_restarts\":" + std::to_string(value.worker_restarts) +
        ",\"token_reloads\":" + std::to_string(value.token_reloads) +
        ",\"token_reload_failures\":" + std::to_string(value.token_reload_failures) + "}";
}

std::string chat_configuration_json(const chat::EffectiveSettings& settings) {
    std::string json = "{\"max_text_bytes\":" + std::to_string(settings.policy.max_text_bytes);
    const auto flag = [&](std::string_view key, bool enabled) {
        json += ",\"";
        json += key;
        json += enabled ? "\":true" : "\":false";
    };
    flag("public_enabled", settings.policy.public_enabled);
    flag("private_enabled", settings.policy.private_enabled);
    flag("actions_enabled", settings.policy.actions_enabled);
    flag("welcome_enabled", settings.welcome_enabled);
    flag("motd_enabled", settings.motd_enabled);
    json += ",\"guest_slow_mode\":{\"mode\":";
    json += json_text(chat::slow_mode_names[static_cast<std::size_t>(settings.policy.guest_slow_mode)]);
    json += ",\"interval_seconds\":" + std::to_string(settings.policy.guest_slow_mode_interval.count()) + '}';
    json += ",\"anti_flood\":";
    if (const auto& flood = settings.anti_flood) {
        json += "{\"max_messages_per_second\":" + std::to_string(flood->messages_per_second) +
            ",\"message_burst\":" + std::to_string(flood->message_burst) +
            ",\"max_bytes_per_second\":" + std::to_string(flood->bytes_per_second) +
            ",\"byte_burst\":" + std::to_string(flood->byte_burst) + '}';
    } else {
        json += "null";
    }
    json += '}';
    return json;
}

std::string search_json(const Snapshot& value) {
    constexpr auto max_safe_integer = (std::uint64_t{1} << 53) - 1;
    std::string json{"{\"statistics\":{"};
    std::string exact;
    for (std::size_t i = 0; i < search::statistic_names.size(); ++i) {
        const auto key = search::statistic_names[i];
        const auto count = std::to_string(value.search.values[i]);
        if (i != 0) { json += ','; }
        json += '\"';
        json += key;
        json += "\":";
        json += count;
        if (value.search.values[i] > max_safe_integer) {
            if (!exact.empty()) { exact += ','; }
            exact += '\"';
            exact += key;
            exact += "\":\"";
            exact += count;
            exact += '\"';
        }
    }
    json += ",\"tracked_searches\":" + std::to_string(value.search.tracked_searches) + "},";
    if (!exact.empty()) { json += "\"statistics_exact\":{" + exact + "},"; }
    json += "\"configuration\":{";
    const auto& s=value.search_settings;
    const auto boolean=[&](std::string_view key,bool enabled){json+='\"';json+=key;json+=enabled?"\":true,":"\":false,";};
    const auto number=[&](std::string_view key,std::uint64_t count){json+='\"';json+=key;json+="\":";json+=std::to_string(count);json+=',';};
    boolean("queries_enabled",s.queries_enabled);boolean("results_enabled",s.results_enabled);
    boolean("guest_queries",s.guests.queries);boolean("guest_results",s.guests.results);boolean("require_result_token",s.require_result_token);
    number("max_active_searches",s.tokens.total);number("max_active_per_user",s.tokens.per_owner);
    number("search_lifetime_seconds",static_cast<std::uint64_t>(s.tokens.lifetime.count()));
    number("query_rate",s.queries.rate);number("query_burst",s.queries.burst);number("query_byte_rate",s.queries.byte_rate);number("query_byte_burst",s.queries.byte_burst);
    number("result_rate",s.results.rate);number("result_burst",s.results.burst);number("result_byte_rate",s.results.byte_rate);number("result_byte_burst",s.results.byte_burst);
    json.pop_back();json+="}}";return json;
}
std::string transfers_json(const transfers::Statistics& statistics, const transfers::SecuritySettings& settings) {
    std::string json{"{\"statistics\":{"};
    for(std::size_t i=0;i<transfers::statistic_names.size();++i){
        if(i){json+=',';}json+='\"';json+=transfers::statistic_names[i];json+="\":";json+=std::to_string(statistics.values[i]);
    }
    json+="},\"configuration\":{";
    const auto boolean=[&](std::string_view key,bool enabled){json+='\"';json+=key;json+=enabled?"\":true,":"\":false,";};
    const auto number=[&](std::string_view key,std::uint32_t count){json+='\"';json+=key;json+="\":";json+=std::to_string(count);json+=',';};
    boolean("ctm_enabled",settings.ctm_enabled);boolean("rcm_enabled",settings.rcm_enabled);
    boolean("guest_initiate",settings.guests.initiate);boolean("guest_receive",settings.guests.receive);
    number("request_rate",settings.flood.requests.rate);number("request_burst",settings.flood.requests.burst);
    number("request_byte_rate",settings.flood.requests.byte_rate);number("request_byte_burst",settings.flood.requests.byte_burst);
    number("incoming_rate",settings.flood.incoming.rate);number("incoming_burst",settings.flood.incoming.burst);
    number("incoming_byte_rate",settings.flood.incoming.byte_rate);number("incoming_byte_burst",settings.flood.incoming.byte_burst);
    json+="\"allowed_protocols\":";
    if (settings.allowed_protocols.any()) { json+="\"any\""; }
    else {
        json+='[';
        bool first=true;
        for (const auto& name : settings.allowed_protocols.names()) {
            if (!first) { json+=','; } first=false;json+='\"';
            for (const char c : name) { if(c=='\"'||c=='\\'){json+='\\';}json+=c; }
            json+='\"';
        }
        json+=']';
    }
    json+="}}";return json;
}
std::string monitoring_json(const Snapshot& value) {
    std::string json = std::string("{\"available\":") + (value.process_available ? "true" : "false");
    const auto field = [&](std::string_view key, std::uint64_t count) {
        json += ",\"";
        json += key;
        json += "\":\"";
        json += std::to_string(count);
        json += '"';
    };
    field("cpu_user_ms", value.cpu_user_ms);
    field("cpu_system_ms", value.cpu_system_ms);
    field("cpu_window_ms", value.cpu_window_ms);
    field("cpu_delta_ms", value.cpu_delta_ms);
    field("rss_bytes", value.rss_bytes);
    field("sessions_accepted", value.sessions_accepted);
    field("sessions_negotiating", value.sessions_negotiating);
    field("sessions_identified", value.sessions_identified);
    field("sessions_ready", value.sessions_ready);
    field("sessions_closing", value.sessions_closing);
    field("sessions_closed", value.sessions_closed);
    field("sessions_created", value.sessions_created);
    field("sessions_completed", value.sessions_completed);
    field("login_samples", value.login_samples);
    field("login_last_ms", value.login_last_ms);
    field("login_max_ms", value.login_max_ms);
    field("reactor_samples", value.reactor_samples);
    field("reactor_last_ms", value.reactor_last_ms);
    field("reactor_max_ms", value.reactor_max_ms);
    field("tracked_ips", value.transport_security.tracked_ips);
    field("tracked_ipv6_64", value.transport_security.tracked_ipv6_64);
    field("tracked_ipv6_48", value.transport_security.tracked_ipv6_48);
    field("history_rejected", value.transport_security.history_rejected);
    field("accept_rate_pauses", value.transport_security.accept_rate_pauses);
    field("tls_rate_rejected", value.transport_security.tls_rate_rejected);
    field("input_rate_closed", value.transport_security.input_rate_closed);
    field("parser_work_closed", value.transport_security.parser_work_closed);
    json += '}';
    return json;
}
} // namespace

std::string status_json(const Snapshot& value, const ApiCounters* api) {
    // Keep the reactor's observation even when the API worker responds later.
    std::string json{"{\"api_version\":\"v1\""};
    if (value.observed_unix_ms) {
        json += ",\"observation\":{\"schema\":1,\"observed_unix_ms\":" +
            std::to_string(*value.observed_unix_ms) + '}';
        if (value.observed_at) {
            const auto elapsed = std::chrono::steady_clock::now() - *value.observed_at;
            const auto age = std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count();
            // Keep the existing observation object readable by older adapters.
            json += ",\"observation_age_ms\":" + std::to_string(std::max(age, decltype(age){0}));
        }
        if (value.observed_uptime_ms) {
            json += ",\"observation_uptime_ms\":" + std::to_string(*value.observed_uptime_ms);
        }
    }
    if (value.chat_settings) {
        json += ",\"chat_configuration\":" + chat_configuration_json(*value.chat_settings);
    }
    const auto unix_ms = [](std::chrono::system_clock::time_point timestamp) {
        return std::to_string(std::chrono::duration_cast<std::chrono::milliseconds>(
            timestamp.time_since_epoch()).count());
    };
    std::string database_json = std::string("{\"enabled\":") + (value.database_enabled ? "true" : "false");
    const auto append_refresh = [&](std::string_view key, const PolicyRefreshObservation& refresh) {
        if (!refresh.checked_at) { return; }
        database_json += ",\"";
        database_json += key;
        database_json += "\":{\"healthy\":";
        database_json += refresh.healthy ? "true" : "false";
        database_json += ",\"checked_unix_ms\":" + unix_ms(*refresh.checked_at);
        if (refresh.last_success_at) {
            database_json += ",\"last_success_unix_ms\":" + unix_ms(*refresh.last_success_at);
        }
        database_json += '}';
    };
    if (value.database_observation) {
        const auto& database = *value.database_observation;
        database_json += database.reachable ? ",\"reachable\":true" : ",\"reachable\":false";
        database_json += ",\"checked_unix_ms\":" + unix_ms(database.checked_at);
        append_refresh("ban_scheduler", database.ban_scheduler);
        if (const auto& wait = database.ban_scheduler_wait) {
            const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - wait->started);
            database_json += ",\"ban_scheduler_blocked_since_unix_ms\":" + unix_ms(wait->since);
            database_json += ",\"ban_scheduler_blocked_for_ms\":" +
                std::to_string(std::max(elapsed, std::chrono::milliseconds::zero()).count());
        }
    }
    append_refresh("account_refresh", value.account_refresh);
    database_json += '}';
    std::string chat_json{"{"};
    // Names are a fixed allowlist; values contain aggregate counters only.
    for (std::size_t i = 0; i < chat::statistic_names.size(); ++i) {
        if (i != 0) { chat_json += ','; }
        chat_json += '\"'; chat_json += chat::statistic_names[i]; chat_json += "\":";
        chat_json += std::to_string(value.chat.values[i]);
    }
    chat_json += ",\"slow_mode_observed\":\"" + std::to_string(value.chat.slow_mode_observed) +
        "\",\"slow_mode_limited\":\"" + std::to_string(value.chat.slow_mode_limited) + "\"}";
    std::string kick_json="{";
    for(std::size_t i=0;i<admin::kick_statistic_names.size();++i){
        if(i){kick_json+=',';}kick_json+='"';kick_json+=admin::kick_statistic_names[i];kick_json+="\":\"";
        kick_json+=std::to_string(value.kick.values[i]);kick_json+='"';
    }
    kick_json+='}';
    std::string mute_json="{";
    for(std::size_t i=0;i<admin::mute_statistic_names.size();++i){
        if(i){mute_json+=',';}mute_json+='"';mute_json+=admin::mute_statistic_names[i];mute_json+="\":\"";
        mute_json+=std::to_string(value.mute.values[i]);mute_json+='"';
    }
    mute_json+='}';
    const auto& ban=value.ban_refresh;
    const std::string ban_json=std::string("{\"enabled\":")+(ban.enabled?"true":"false")+
        ",\"degraded\":"+(ban.degraded?"true":"false")+",\"reads\":\""+std::to_string(ban.reads)+
        "\",\"failures\":\""+std::to_string(ban.failures)+"\",\"applied\":\""+std::to_string(ban.applied)+
        "\",\"sessions_closed\":\""+std::to_string(ban.sessions_closed)+"\",\"last_success_at\":"+std::to_string(ban.last_success_at)+"}";
    return json + ",\"server\":{\"product_id\":\"dc24h\",\"name\":\"dc24h.eu\",\"version\":\"" +
        std::string(dc24h::version) + "\"" +
        (value.instance_id.empty() ? std::string{} : ",\"instance_id\":" + json_text(value.instance_id)) +
        (value.adcs_keyprint ? ",\"adcs_keyprint\":" + json_text(std::string(adcs::keyprint_prefix).append(
            value.adcs_keyprint->data(), value.adcs_keyprint->size())) : std::string{}) +
        (value.pinned_adcs_url.empty() ? std::string{} : ",\"pinned_adcs_url\":" + json_text(value.pinned_adcs_url)) +
        (value.hub_name.empty() ? std::string{} : ",\"hub_name\":" + json_text(value.hub_name) +
            ",\"hub_name_editable\":" + (value.hub_name_editable ? "true" : "false") +
            ",\"hub_description\":" + json_text(value.hub_description) + ",\"hub_topic\":" + json_text(value.hub_topic) +
            ",\"hub_profile_editable\":" + (value.hub_profile_editable ? "true" : "false") +
            ",\"hub_role_welcome_editable\":" + (value.hub_profile_editable && value.database_enabled ? "true" : "false")) +
        (value.bot_nickname.empty() ? std::string{} : ",\"bot_nickname\":" + json_text(value.bot_nickname) +
            ",\"bot_description\":" + json_text(value.bot_description)) +
        (value.share_limits ? ",\"share_limits\":" + share_limits_json(*value.share_limits) : std::string{}) +
        (value.user_capacity ? ",\"user_limits\":" + user_capacity_json(*value.user_capacity) +
            ",\"user_limit_overrides\":" + user_capacity_overrides_json(*value.user_capacity) +
            ",\"user_limit_configuration\":" + user_capacity_configuration_json(*value.user_capacity) +
            ",\"user_limit_revision\":\"" + std::to_string(value.user_limit_revision) + "\"" : std::string{}) +
        (value.hub_send_user_info ? std::string(",\"hub_send_user_info\":") + (*value.hub_send_user_info ? "1" : "0") : std::string{}) +
        ",\"core_running\":" + (value.core_running ? "true" : "false") +
        ",\"uptime_seconds\":" + std::to_string(value.uptime_seconds) + "},\"network\":{\"active_connections\":" +
        std::to_string(value.active_connections) + ",\"accepted_connections\":" + std::to_string(value.accepted_connections) +
        ",\"adc_frames\":" + std::to_string(value.adc_frames) + ",\"adcs_handshakes\":" + std::to_string(value.adcs_handshakes) +
        ",\"security_rejected\":" + std::to_string(value.security_rejected) + ",\"security_closed\":" +
        std::to_string(value.security_closed) + ",\"rejected_connections\":" + std::to_string(value.rejected_connections) +
        ",\"closed_connections\":" + std::to_string(value.closed_connections) +
        ",\"received_bytes\":" + std::to_string(value.received_bytes) + ",\"sent_bytes\":" + std::to_string(value.sent_bytes) +
        ",\"peak_connections\":" + std::to_string(value.peak_connections) +
        ",\"listeners_started\":" + (value.listeners_started ? "true" : "false") +
        ",\"accepting\":" + (value.listeners_ready ? "true" : "false") +
        ",\"accept_cooldown\":" + (value.accept_cooldown ? "true" : "false") +
        ",\"connection_capacity_available\":" + (value.connection_capacity_available ? "true" : "false") +
        ",\"accept_pauses\":" + std::to_string(value.accept_pauses) + "},\"users\":{\"online\":" +
        std::to_string(value.online_users) + ",\"peak_online\":" + std::to_string(value.peak_online_users) +
        ",\"successful_logins\":" + std::to_string(value.successful_logins) + "},\"chat\":" + chat_json + ",\"kick\":"+kick_json+",\"mute\":"+mute_json+(ban.enabled?",\"ban_refresh\":"+ban_json:std::string{})+",\"search\":" + search_json(value) + ",\"transfers\":" + transfers_json(value.transfers, value.transfer_settings) + ",\"database\":" +
        database_json + ",\"dashboard\":" + dashboard_json(value) +
        (value.configuration ? ",\"configuration\":" + configuration_json(*value.configuration) : "") +
        ",\"monitoring\":" + monitoring_json(value) +
        (value.user_capacity_status ? ",\"user_capacity\":" + user_capacity_status_json(*value.user_capacity_status) : std::string{}) +
        (api ? ",\"api_security\":" + api_security_json(*api) : "") + "}\n";
}

} // namespace dc24h::api::server_detail
