#include "dc24h/users/session_manager.hpp"
#include "dc24h/security/roles.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <exception>
#include <limits>
#include <stdexcept>
#include <type_traits>
#include <utility>

namespace dc24h::users {
void SessionManager::ShareSum::replace(std::uint64_t previous, std::uint64_t current) noexcept {
    // Retain the exact sum so departures can bring it back below the cap.
    // The carry is bounded by the maximum number of sessions.
    if (low < previous) { --high; }
    low -= previous;
    low += current;
    if (low < current) { ++high; }
}

std::uint64_t SessionManager::ShareSum::capped() const noexcept {
    return high == 0 ? low : std::numeric_limits<std::uint64_t>::max();
}

void SessionManager::update_ready_share(ShareTotals previous, ShareTotals current) noexcept {
    ready_shared_bytes_.replace(previous.bytes, current.bytes);
    ready_shared_files_.replace(previous.files, current.files);
}

ShareTotals SessionManager::ready_share_totals() const noexcept {
    return {ready_shared_bytes_.capped(), ready_shared_files_.capped()};
}

std::optional<Snapshot> SessionManager::snapshot(SessionId id) const {
    const auto* model = find(id);
    return model ? std::optional<Snapshot>{model->snapshot()} : std::nullopt;
}
std::vector<Snapshot> SessionManager::page(std::uint64_t after, std::size_t limit) const {
    if (limit == 0 || limit > max_page_size) { throw std::invalid_argument("Invalid session snapshot page size"); }
    std::vector<Snapshot> result;
    result.reserve(std::min(limit, size()));
    for (auto it = sessions_.upper_bound(after); it != sessions_.end() && result.size() < limit; ++it) {
        result.push_back(it->second->snapshot());
    }
    return result;
}
std::vector<SessionId> SessionManager::public_users(std::uint64_t after, std::size_t limit) const {
    if (limit == 0 || limit > max_page_size) { throw std::invalid_argument("Invalid public user page size"); }
    auto identified = identified_members_.upper_bound(after);
    auto ready = ready_members_.upper_bound(after);
    const auto identified_end = identified_members_.end();
    const auto ready_end = ready_members_.end();
    std::vector<SessionId> result;
    if (identified == identified_end && ready == ready_end) { return result; }
    result.reserve(std::min(limit, identified_members_.size() + ready_members_.size()));
    while (result.size() < limit && (identified != identified_end || ready != ready_end)) {
        const bool take_ready = identified == identified_end || (ready != ready_end && ready->first < identified->first);
        auto& next = take_ready ? ready : identified;
        result.push_back(*SessionId::from_value(next->first));
        ++next;
    }
    return result;
}
std::vector<SessionId> SessionManager::ready_users(const std::function<bool(const Session&)>& select) const {
    std::vector<SessionId> result;
    if (!select) { result.reserve(ready_members_.size()); }
    for (const auto& [id, model] : ready_members_) {
        if (!select || select(*model)) { result.push_back(*SessionId::from_value(id)); }
    }
    return result;
}
void SessionManager::export_presence(PresenceDirectory& out) const noexcept {
    out = {};
    for (const auto& entry : ready_members_) {
        const auto& model = *entry.second;
        const auto& sid = model.identity()->sid();
        const auto& nickname = model.identity()->nickname();
        bool bad = sid.size() != 4 || nickname.empty() || nickname.size() > out.users[0].nickname.size();
        for (const char value : sid) {
            const auto byte = static_cast<unsigned char>(value);
            bad = bad || !((byte >= 'A' && byte <= 'Z') || (byte >= '2' && byte <= '7'));
        }
        for (const char value : nickname) {
            const auto byte = static_cast<unsigned char>(value);
            bad = bad || byte < 0x20 || byte == 0x7f;
        }
        if (bad) { out.truncated = true; continue; }
        if (out.count == presence_capacity) { out.truncated = true; return; }
        auto& slot = out.users[out.count];
        slot.session_id = model.id().value();
        std::memcpy(slot.sid.data(), sid.data(), sid.size());
        std::memcpy(slot.nickname.data(), nickname.data(), nickname.size());
        slot.nickname_len = static_cast<std::uint8_t>(nickname.size());
        slot.transport = model.transport();
        const auto authentication = model.authentication();
        slot.role = authentication ? authentication->role : accounts::Role::guest;
        const auto mute = model.chat_mute();
        slot.public_muted = mute.public_chat;
        slot.private_muted = mute.private_chat;
        ++out.count;
    }
}

} // namespace dc24h::users
