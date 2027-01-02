#pragma once

#include "dc24h/adc/login.hpp"
#include "dc24h/adc/hublist.hpp"
#include "dc24h/adc/sch.hpp"
#include "dc24h/adc/res.hpp"
#include "dc24h/adc/serializer.hpp"
#include "dc24h/adc/status.hpp"
#include "dc24h/adc/presence_flood.hpp"
#include "dc24h/adc/connection_errors.hpp"
#include "dc24h/adc/msg.hpp"
#include "dc24h/logging/event_sink.hpp"
#include "dc24h/security/moderation.hpp"
#include "dc24h/text/public_text.hpp"
#include "dc24h/transfers/protocol.hpp"

#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <deque>
#include <iomanip>
#include <limits>
#include <locale>
#include <new>
#include <sstream>
#include <stdexcept>
#include <type_traits>
#include <utility>

namespace dc24h::adc {

struct LoginHub::ReceiveAttempts {
    chat::Attempt chat;
    search::Attempt search;
    transfers::Attempt transfer;
    std::string_view outcome{};
    std::string_view hub_command{};
};

struct LoginHub::OutputFrame {
    using Owned = PreparedFrame;
    using Shared = std::shared_ptr<const PreparedFrame>;
    std::variant<Owned,Shared,SharedPublicChatFrame,SharedPrivateChatFrame,SharedHubMessageFrame,SharedSearchFrame,SharedResultFrame,SharedConnectionFrame,SharedStatusFrame> content;
    Completion completion;
    bool checked{false};
    bool pinned{false};
    [[nodiscard]] bool is_shared_chat() const noexcept {
        return std::holds_alternative<SharedPublicChatFrame>(content) ||
            std::holds_alternative<SharedPrivateChatFrame>(content) ||
            std::holds_alternative<SharedHubMessageFrame>(content);
    }
    [[nodiscard]] bool valid_chat_recipient(const ClientSession& session) const noexcept {
        if (session.state() != ConnectionState::normal) { return false; }
        if (const auto* packet = std::get_if<SharedPrivateChatFrame>(&content)) {
            const auto& message = (*packet)->message();
            return message.target == session.sid() ||
                (message.type == MessageType::echo && message.source == session.sid());
        }
        return true;
    }
    [[nodiscard]] const Message& message() const noexcept {
        return std::visit([](const auto& frame) -> const Message& {
            if constexpr (std::is_same_v<std::decay_t<decltype(frame)>, Owned>) { return frame.message; }
            else if constexpr (std::is_same_v<std::decay_t<decltype(frame)>, Shared>) { return frame->message; }
            else { return frame->message(); }
        }, content);
    }
    [[nodiscard]] std::string_view wire() const noexcept {
        return std::visit([](const auto& frame) -> std::string_view {
            if constexpr (std::is_same_v<std::decay_t<decltype(frame)>, Owned>) { return frame.wire; }
            else if constexpr (std::is_same_v<std::decay_t<decltype(frame)>, Shared>) { return frame->wire; }
            else { return frame->wire(); }
        }, content);
    }
};

struct LoginHub::Peer {
    struct WelcomeNotices {
        static constexpr std::size_t topic_index = 5;
        std::size_t online_users{};
        long double shared_bytes{};
        bool summary{};
        bool defer_topic{};
        std::array<SharedHubMessageFrame, topic_index + 1> notices{};
        std::size_t next_notice{};
    };
    struct KickPreview {
        Id target;
        users::TimePoint expires;
        bool conditional{};
        std::uint64_t baseline{}, policy_sequence{};
    };
    struct MutedAnnouncement {
        std::string command;
        std::uint64_t generation;
    };
    static security::AuthenticationAddress address_key(std::string_view address) {
        const auto key = security::AuthenticationAddress::parse(address);
        if (!key) { throw std::invalid_argument("Invalid authentication peer address"); }
        return *key;
    }
    Peer(std::shared_ptr<SidPool> pool, std::string_view address, const users::Session& model,
         const std::optional<chat::FloodLimits>& limits, const search::SecuritySettings& search_settings,
         const transfers::SecuritySettings& transfer_settings, bool ping)
        : session(std::move(pool), address, ping ? SupportPolicy{{"BASE", "TIGR", "PING"}} : SupportPolicy{}),
          peer_address(address_key(address)), numeric_address(address), lifecycle(model),
          search_guard(search_settings), search_permissions(search_settings.guests),
          transfer_permissions(transfer_settings.guests), transfer_guard(transfer_settings.flood) { if (limits) { anti_flood.emplace(*limits); } }
    ClientSession session;
    security::AuthenticationAddress peer_address;
    std::string numeric_address, tls_version;
    PasswordChallenge authentication;
    std::optional<std::uint64_t> pending_account;
    std::optional<accounts::AccountId> verified_account;
    accounts::Role authentication_role{accounts::Role::registered};
    const users::Session& lifecycle;
    std::deque<OutputFrame> output;
    SharedWelcomeFrame public_inf;
    std::optional<WelcomeNotices> welcome_notices;
    std::optional<KickPreview> kick_preview;
    std::optional<bans::Timestamp> warning_at;
    std::optional<users::TimePoint> last_guest_public_message;
    std::optional<users::TimePoint> last_slow_mode_notice;
    std::optional<security::ModerationTarget> moderation_close_target;
    std::optional<accounts::AccountId> moderated_account;
    std::uint64_t public_flood_rejections{};
    std::uint64_t publication{};
    std::optional<std::uint64_t> departure_cutoff;
    std::size_t offset{0};
    std::size_t queued{0};
    bool quit_queued{false};
    bool hub_info_sent{};
    bool plain_notices{};
    bool receive_optional_broadcasts{true};
    users::TimePoint optional_broadcasts_snoozed_until{};
    std::vector<MutedAnnouncement> muted_announcements;
    unsigned rejection_status{};
    std::optional<chat::FloodGuard> anti_flood;
    search::SearchGuard search_guard;
    search::Permissions search_permissions;
    transfers::Permissions transfer_permissions;
    transfers::TransferGuard transfer_guard;
    PresenceGuard presence{};
};

struct LoginHub::CommandBot {
    // Its protocol SID is outside the pool used for real connections.
    static constexpr auto sid_value = max_sid_value;
    const Sid sid = *Sid::from_value(sid_value);
    const std::string cid;
    std::string nickname;
    std::string description;

    explicit CommandBot(const hub::Profile& profile)
        : cid(new_cid()), nickname(profile.bot_nickname), description(profile.bot_description) {}

    [[nodiscard]] Message information() const {
        return command_bot_information(sid, cid, nickname, description);
    }

    [[nodiscard]] std::optional<PreparedFrame> private_message(std::string_view target, std::string_view text) const;

private:
    static std::string new_cid() {
        TigerDigest bytes{};
        if (RAND_bytes(bytes.data(), static_cast<int>(bytes.size())) != 1) {
            throw std::runtime_error("Command bot CID generation failed");
        }
        return tiger_base32(bytes);
    }
};

namespace login_detail {
inline std::string_view take_word(std::string_view& text) noexcept {
    const auto space=text.find(' ');
    const auto word=text.substr(0,space);
    text=space==std::string_view::npos?std::string_view{}:text.substr(space+1);
    return word;
}

inline std::string share_denial(users::ShareRange range, users::ShareViolation violation) {
    const bool below = violation == users::ShareViolation::below_minimum;
    const auto bound = below ? range.minimum : range.maximum;
    return (below ? "Share size is below the minimum of " : "Share size exceeds the maximum of ") +
        std::to_string(bound) + " bytes";
}

inline std::size_t message_bytes(const Message& message) noexcept {
    constexpr auto cap = max_frame_bytes + 1;
    if (message.parameters.size() > max_parameters || message.features.size() > max_feature_selectors) { return std::numeric_limits<std::size_t>::max(); }
    std::size_t bytes = 4;
    const auto add = [&](std::size_t size) { bytes = size >= cap - bytes ? cap : bytes + size; };
    if (message.source) { add(1); add(message.source->size()); }
    if (message.target) { add(1); add(message.target->size()); }
    if (!message.features.empty()) { add(1); }
    for (const auto& feature : message.features) { add(1); add(feature.name.size()); }
    for (const auto& field : message.parameters) { add(1); add(field.size()); }
    return bytes == cap ? std::numeric_limits<std::size_t>::max() : bytes;
}

inline void check_model(users::MutationResult result) {
    if (result) { throw std::logic_error("Session lifecycle transition rejected"); }
}
inline bool public_member(const users::Session& model) noexcept {
    return model.phase()==users::Phase::identified || model.phase()==users::Phase::ready;
}

inline void kick_increment(std::uint64_t& value) noexcept { if(value!=std::numeric_limits<std::uint64_t>::max()){++value;} }
} // namespace login_detail

} // namespace dc24h::adc
