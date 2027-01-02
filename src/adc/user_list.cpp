#include "dc24h/adc/user_list.hpp"
#include "dc24h/adc/serializer.hpp"

namespace dc24h::adc {
namespace {
bool verified(const ClientInfo& info) noexcept {
    const auto identity = info.identity();
    const auto cid = info.field("ID");
    return identity && cid && TigerCid::parse(*cid) == identity->cid() && info.field("NI");
}
}
Message hub_information(const hub::Profile& profile, bool include_failover) {
    Message info{MessageType::info, "INF", Command::inf, {}, {}, {}, {}, {}};
    const auto failover = include_failover ? profile.failover_addresses.wire_value() : std::string_view{};
    info.parameters.reserve(failover.empty() ? 3 : 4);
    info.parameters.emplace_back("CT32");
    info.parameters.emplace_back("NI").append(profile.name);
    info.parameters.emplace_back("DE").append(profile.description);
    if (!failover.empty()) { info.parameters.emplace_back("FO").append(failover); }
    return info;
}
std::optional<Message> UserList::public_inf(const users::Session& member, const ClientInfo& info) {
    const auto* identity = member.identity();
    if (!identity || !verified(info) || info.field("ID") != identity->cid() ||
        info.field("NI") != identity->nickname()) { return std::nullopt; }
    const auto sid = Sid::parse(identity->sid());
    if (!sid || sid->value() == 0 || info.source() != *sid) { return std::nullopt; }
    return info.public_message(*sid);
}
UserListResult UserList::prepare(users::SessionId joining, const ClientSession& client,
        const InfoLookup& lookup, std::size_t budget, const hub::Profile& profile, bool include_hub_info,
        std::optional<Message> bot) const {
    const auto* model = sessions_.find(joining);
    if (!model || model->phase() != users::Phase::negotiating || client.state() != ConnectionState::synchronizing) {
        return UserListError::invalid_state;
    }
    const auto own_sid = Sid::parse(client.sid());
    if (!own_sid || own_sid->value() == 0 || !client.info() || client.info()->source() != *own_sid ||
        !verified(*client.info())) {
        return UserListError::invalid_identity;
    }
    if (sessions_.by_sid(client.sid()) || sessions_.by_cid(*client.info()->field("ID")) ||
        sessions_.by_nickname(*client.info()->field("NI"))) { return UserListError::invalid_identity; }
    std::vector<SharedWelcomeFrame> frames;
    std::size_t bytes = 0;
    // Include the recipient, who will be ready when these messages reach it.
    std::size_t online_users = 1;
    long double shared_bytes = static_cast<long double>(client.info()->integer("SS").value_or(0));
    const auto append_shared = [&](SharedWelcomeFrame frame) {
        if (frame->wire.size() > budget - bytes) { return false; }
        bytes += frame->wire.size();
        frames.push_back(std::move(frame));
        return true;
    };
    const auto append = [&](Message message, SharedWelcomeFrame* cache = nullptr) {
        auto encoded = serialize(message);
        auto* wire = std::get_if<std::string>(&encoded);
        if (!wire || wire->size() > budget - bytes) { return false; }
        auto frame = std::make_shared<const PreparedFrame>(PreparedFrame{std::move(message), std::move(*wire)});
        if (cache) { *cache = frame; }
        return append_shared(std::move(frame));
    };
    // Construct each parameter in an owned vector. A temporary initializer_list
    // of heap-backed strings can leak during injected allocation failure on
    // GCC 11 (Ubuntu 22.04), before the aggregate Message is fully created.
    if (include_hub_info && !append(hub_information(profile))) { return UserListError::output_limit; }
    std::uint64_t after = 0;
    for (;;) {
        const auto page = sessions_.public_users(after, users::SessionManager::max_page_size);
        if (page.empty()) { break; }
        for (const auto id : page) {
            const auto* existing = sessions_.find(id);
            const auto [info, cache] = lookup ? lookup(id) : MemberInfo{};
            if (!existing || !info) { return UserListError::inconsistent_source; }
            if (existing->ready()) {
                ++online_users;
                shared_bytes += static_cast<long double>(info->integer("SS").value_or(0));
            }
            if (cache && *cache) {
                const auto* identity = existing->identity();
                const auto sid = identity ? Sid::parse(identity->sid()) : std::nullopt;
                if (!sid || info->source() != *sid || (*cache)->message.source != identity->sid() ||
                    info->field("ID") != identity->cid() || info->field("NI") != identity->nickname()) {
                    return UserListError::inconsistent_source;
                }
                if (!append_shared(*cache)) { return UserListError::output_limit; }
            } else {
                auto message = public_inf(*existing, *info);
                if (!message) { return UserListError::inconsistent_source; }
                if (!append(std::move(*message), cache)) { return UserListError::output_limit; }
            }
        }
        after = page.back().value();
    }
    if (bot && !append(std::move(*bot))) { return UserListError::output_limit; }
    if (!append(client.info()->public_message(*own_sid))) { return UserListError::output_limit; }
    return InitialUserList(std::move(frames), bytes, online_users, shared_bytes);
}
} // namespace dc24h::adc
