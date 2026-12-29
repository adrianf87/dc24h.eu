#include "json.hpp"
#include "dc24h/api/server.hpp"
#include "dc24h/security/roles.hpp"
#include "dc24h/text/public_text.hpp"

#include <algorithm>

namespace dc24h::api {
using namespace server_detail;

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
    std::string json = "{\"global\":" + std::to_string(capacity.global.value());
    for (std::size_t rank = 0; rank < accounts::role_catalog.size(); ++rank) {
        json += "," + json_text(accounts::role_key(accounts::role_catalog[rank])) + ":" + std::to_string(capacity.by_rank[rank].value());
    }
    return json + '}';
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

std::string user_capacity_usage_json(const users::CapacityUsage& usage) {
    const auto slots_json = [](const users::CapacityUsage::Slots& slots, std::size_t available) {
        return "{\"maximum\":" + std::to_string(slots.maximum) + ",\"reserved\":" + std::to_string(slots.reserved) +
            ",\"available\":" + std::to_string(available) + '}';
    };
    const auto shared_available = usage.global.available();
    std::string json = "{\"sessions\":" + slots_json(usage.sessions, usage.sessions.available()) +
        ",\"global\":" + slots_json(usage.global, shared_available) + ",\"roles\":{";
    for (std::size_t rank = 0; rank < accounts::role_catalog.size(); ++rank) {
        if (rank != 0) { json += ','; }
        const auto& slots = usage.by_rank[rank];
        json += json_text(accounts::role_key(accounts::role_catalog[rank])) + ':' +
            slots_json(slots, std::min(shared_available, slots.available()));
    }
    return json + "}}";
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
