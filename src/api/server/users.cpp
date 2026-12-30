#include "json.hpp"
#include "dc24h/api/server.hpp"
#include "dc24h/security/roles.hpp"
#include "dc24h/text/public_text.hpp"

#include <algorithm>

namespace dc24h::api {
using namespace server_detail;

namespace {
std::string user_capacity_values(const users::UserCapacity& capacity, auto value) {
    std::string json = "{\"global\":" + std::to_string(value(capacity.global));
    for (std::size_t rank = 0; rank < accounts::role_catalog.size(); ++rank) {
        json += "," + json_text(accounts::role_key(accounts::role_catalog[rank])) + ":" +
            std::to_string(value(capacity.by_rank[rank]));
    }
    return json + '}';
}
}

std::string share_limits_json(const users::ShareLimits& limits) {
    const auto range_json = [](const users::ShareRange& range) {
        return "{\"min_share\":\"" + std::to_string(range.minimum) + "\",\"max_share\":\"" + std::to_string(range.maximum) + "\"}";
    };
    std::string json = "{\"global\":" + range_json(limits.global);
    for (std::size_t rank = 0; rank < accounts::role_catalog.size(); ++rank) {
        json += "," + json_text(accounts::role_key(accounts::role_catalog[rank])) + ":" + range_json(limits.by_rank[rank]);
    }
    return json + '}';
}

std::string user_capacity_json(const users::UserCapacity& capacity) {
    return user_capacity_values(capacity, [](const auto& limit) { return limit.value(); });
}

std::string user_capacity_overrides_json(const users::UserCapacity& capacity) {
    std::string json = "{";
    if (const auto saved = capacity.global.saved) { json += "\"global\":" + std::to_string(*saved); }
    for (std::size_t rank = 0; rank < accounts::role_catalog.size(); ++rank) {
        if (const auto saved = capacity.by_rank[rank].saved) {
            if (json.size() > 1) { json += ','; }
            json += json_text(accounts::role_key(accounts::role_catalog[rank])) + ':' + std::to_string(*saved);
        }
    }
    return json + '}';
}

std::string user_capacity_configuration_json(const users::UserCapacity& capacity) {
    return "{\"defaults\":" + user_capacity_values(capacity, [](const auto& limit) { return limit.configured; }) +
        ",\"global_cli_ceiling\":" + (capacity.global.configured_is_ceiling ? "true}" : "false}");
}

std::string user_capacity_status_json(const users::CapacityStatus& status) {
    const auto slots_json = [](const users::CapacityUsage::Slots& slots, std::size_t available) {
        return "{\"maximum\":" + std::to_string(slots.maximum) + ",\"reserved\":" + std::to_string(slots.reserved) +
            ",\"available\":" + std::to_string(available) + '}';
    };
    const auto& usage = status.usage;
    const auto shared_available = usage.global.available();
    std::string json = "{\"applied_revision\":\"" + std::to_string(status.applied_revision) +
        "\",\"sessions\":" + slots_json(usage.sessions, usage.sessions.available()) +
        ",\"global\":" + slots_json(usage.global, shared_available) + ",\"roles\":{";
    for (std::size_t rank = 0; rank < accounts::role_catalog.size(); ++rank) {
        if (rank != 0) { json += ','; }
        const auto& slots = usage.by_rank[rank];
        json += json_text(accounts::role_key(accounts::role_catalog[rank])) + ':' +
            slots_json(slots, std::min(shared_available, slots.available()));
    }
    const auto counter_json = [](const users::CapacityDenials::Counter& counter) {
        return "{\"total\":\"" + std::to_string(counter.total) + "\",\"last_minute\":\"" +
            std::to_string(counter.last_minute) + "\"}";
    };
    const auto& denials = status.denials;
    json += "},\"denials\":{\"connections\":" + counter_json(denials.connections) +
        ",\"sessions\":" + counter_json(denials.sessions) + ",\"global\":" + counter_json(denials.global) +
        ",\"role_changes\":" + counter_json(denials.role_changes) +
        ",\"welcome_output\":" + counter_json(denials.welcome_output) +
        ",\"pending_logins\":" + counter_json(denials.pending_logins) +
        ",\"tls_handshakes\":" + counter_json(denials.tls_handshakes) + ",\"roles\":{";
    for (std::size_t rank = 0; rank < accounts::role_catalog.size(); ++rank) {
        if (rank != 0) { json += ','; }
        json += json_text(accounts::role_key(accounts::role_catalog[rank])) + ':' + counter_json(denials.by_rank[rank]);
    }
    const auto& negotiation = status.negotiation;
    json += "}},\"transports\":{\"adc\":" + std::to_string(usage.adc_sessions) +
        ",\"adcs\":" + std::to_string(usage.adcs_sessions) + "},\"negotiation\":{\"pending_logins\":" +
        slots_json(negotiation.pending_logins, negotiation.pending_logins.available());
    if (const auto& slots = negotiation.tls_handshakes) {
        json += ",\"tls_handshakes\":" + slots_json(*slots, slots->available());
    }
    const auto& admission = status.admission;
    json += "},\"admission\":{\"paused\":";
    if (!admission.paused) { json += "null"; }
    else {
        switch (*admission.paused) {
        case users::AdmissionPause::rate: json += "\"rate\""; break;
        case users::AdmissionPause::descriptors: json += "\"descriptors\""; break;
        case users::AdmissionPause::resources: json += "\"resources\""; break;
        }
    }
    json += ",\"descriptor_pauses\":\"" + std::to_string(admission.descriptor_pauses) +
        "\",\"resource_pauses\":\"" + std::to_string(admission.resource_pauses) + '"';
    if (admission.descriptor_limit) {
        json += ",\"descriptor_limit\":\"" + std::to_string(*admission.descriptor_limit) + '"';
    }
    return json + "},\"pressure\":{\"threshold_percent\":" + std::to_string(users::CapacityPressure::threshold_percent) +
        ",\"sessions_seconds\":\"" + std::to_string(status.pressure.sessions_seconds) +
        "\",\"global_seconds\":\"" + std::to_string(status.pressure.global_seconds) +
        "\"},\"output\":{\"per_client_bytes\":" + std::to_string(status.output.per_client_bytes) +
        ",\"total_bytes\":" + std::to_string(status.output.total_bytes) +
        ",\"queued_bytes\":" + std::to_string(status.output.queued_bytes) + "}}";
}

std::string users_json(const users::PresenceDirectory& directory, std::string_view moderation_instance) {
    std::string rows = "[";
    const auto limit = std::min<std::size_t>(directory.count, directory.users.size());
    bool truncated = directory.truncated || directory.count > limit;
    for (std::size_t index = 0; index < limit; ++index) {
        const auto& user = directory.users[index];
        const auto sid_ok = std::ranges::all_of(user.sid, [](char value) {
            return (value >= 'A' && value <= 'Z') || (value >= '2' && value <= '7');
        });
        const auto role = accounts::role_key(user.role);
        if (!user.session_id || !sid_ok || !security::role_rank(user.role) ||
            !user.nickname_len || user.nickname_len > user.nickname.size() ||
            (user.transport != users::Transport::adc && user.transport != users::Transport::adcs)) {
            truncated = true;
            continue;
        }
        const std::string_view nickname(user.nickname.data(), user.nickname_len);
        if (!text::valid_public_text(nickname, true)) {
            truncated = true;
            continue;
        }
        if (rows.size() > 1) { rows += ','; }
        rows += "{\"session\":\"" + std::to_string(user.session_id) +
            "\",\"sid\":" + json_text(std::string_view(user.sid.data(), user.sid.size())) +
            ",\"nickname\":" + json_text(nickname) +
            ",\"transport\":\"" + (user.transport == users::Transport::adcs ? "adcs" : "adc") +
            "\",\"role\":" + json_text(role) +
            ",\"public_muted\":" + (user.public_muted ? "true" : "false") +
            ",\"private_muted\":" + (user.private_muted ? "true" : "false") + "}";
    }
    rows += ']';
    auto json = std::string("{\"schema\":1,\"truncated\":") + (truncated ? "true" : "false") + ",\"users\":" + rows;
    if (!moderation_instance.empty()) { json += ",\"moderation_instance\":" + json_text(moderation_instance); }
    return json + "}\n";
}

} // namespace dc24h::api
