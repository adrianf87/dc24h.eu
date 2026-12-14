#include "internal.hpp"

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

std::string users_json(const users::PresenceDirectory& directory) {
    std::string rows = "[";
    bool truncated = directory.truncated;
    bool first = true;
    const auto cap = static_cast<std::uint32_t>(users::presence_capacity);
    const auto limit = directory.count < cap ? directory.count : cap;
    for (std::uint32_t index = 0; index < limit; ++index) {
        const auto& user = directory.users[index];
        if (user.nickname_len == 0 || static_cast<std::size_t>(user.nickname_len) > user.nickname.size()) { truncated = true; continue; }
        bool controls = false;
        for (std::uint8_t byte_index = 0; byte_index < user.nickname_len; ++byte_index) {
            const auto byte = static_cast<unsigned char>(user.nickname[byte_index]);
            controls = controls || byte < 0x20 || byte == 0x7f;
        }
        bool sid_ok = true;
        for (const char value : user.sid) {
            const auto byte = static_cast<unsigned char>(value);
            sid_ok = sid_ok && ((byte >= 'A' && byte <= 'Z') || (byte >= '2' && byte <= '7'));
        }
        const auto role = accounts::role_key(user.role);
        if (controls || !sid_ok || role.empty()) { truncated = true; continue; }
        const std::string row = std::string("{\"session\":\"") + std::to_string(user.session_id) +
            "\",\"sid\":" + json_text(std::string_view(user.sid.data(), user.sid.size())) +
            ",\"nickname\":" + json_text(std::string_view(user.nickname.data(), user.nickname_len)) +
            ",\"transport\":\"" + (user.transport == users::Transport::adcs ? "adcs" : "adc") +
            "\",\"role\":" + json_text(role) +
            ",\"public_muted\":" + (user.public_muted ? "true" : "false") +
            ",\"private_muted\":" + (user.private_muted ? "true" : "false") + "}";
        if (rows.size() + row.size() > 11000) { truncated = true; break; }
        if (!first) { rows += ','; }
        first = false;
        rows += row;
    }
    rows += ']';
    return std::string("{\"schema\":1,\"truncated\":") + (truncated ? "true" : "false") + ",\"users\":" + rows + "}\n";
}

} // namespace dc24h::api
