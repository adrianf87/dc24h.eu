#pragma once

#include "dc24h/hub/message_actions.hpp"
#include "dc24h/hub/role_welcome.hpp"
#include "dc24h/hublist/settings.hpp"
#include "dc24h/text/public_text.hpp"
#include "dc24h/users/limits.hpp"
#include "dc24h/users/user.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace dc24h::hub {
inline constexpr std::string_view default_description = "Direct Connect hub";
inline constexpr std::string_view default_bot_description = "Hub command bot";
inline constexpr std::size_t max_field_bytes = 256;
inline constexpr char send_user_info_key[] = "send_user_info";
inline constexpr std::string_view default_language = "us";

[[nodiscard]] inline bool valid_language_code(std::string_view code) noexcept {
    const auto letter = [](char ch) { return ch >= 'a' && ch <= 'z'; };
    return code.size() == 2 && letter(code[0]) && letter(code[1]);
}

struct LanguagePack {
    std::string code;
    std::map<std::string, std::string, std::less<>> messages;
    [[nodiscard]] bool operator==(const LanguagePack&) const = default;
};

[[nodiscard]] inline std::optional<bool> parse_send_user_info(std::string_view value) noexcept {
    if (value == "0") { return false; }
    if (value == "1") { return true; }
    return std::nullopt;
}

struct Profile {
    std::string name{text::default_hub_name};
    std::string description{default_description};
    std::string topic;
    std::string bot_nickname{text::default_hub_name};
    std::string bot_description{default_bot_description};
    hublist::FailoverAddresses failover_addresses;
    users::ShareLimits share_limits{};
    std::optional<users::UserCapacity> user_capacity{};
    bool default_send_user_info{};
    std::optional<bool> saved_send_user_info{};
    std::optional<std::string> saved_language;
    std::shared_ptr<const LanguagePack> language_pack;
    RoleWelcomes role_welcomes{};
    std::shared_ptr<const MessageActions> message_actions;
    // Runtime metadata assigned by HubProfile. The on-disk profile format is independent.
    std::uint64_t user_limit_revision{};
    std::uint64_t message_action_generation{};

    [[nodiscard]] bool send_user_info() const noexcept { return saved_send_user_info.value_or(default_send_user_info); }
    [[nodiscard]] std::string_view language_code() const noexcept {
        return language_pack ? std::string_view(language_pack->code) : default_language;
    }
    [[nodiscard]] std::string_view message(std::string_view english) const {
        if (language_pack) {
            if (const auto found = language_pack->messages.find(english); found != language_pack->messages.end()) {
                return found->second;
            }
        }
        return english;
    }
    [[nodiscard]] bool operator==(const Profile&) const = default;
};

[[nodiscard]] inline bool valid_hub_topic(std::string_view value) {
    return value.size() <= max_field_bytes && text::valid_public_text(value);
}

inline bool valid_profile(const Profile& profile) {
    const auto description_ok = [](std::string_view value) {
        return value.size() <= max_field_bytes && text::valid_public_text(std::string("DE").append(value));
    };
    return text::valid_hub_name(profile.name) &&
        description_ok(profile.description) &&
        valid_hub_topic(profile.topic) &&
        !profile.bot_nickname.empty() && profile.bot_nickname.size() <= users::max_nickname_bytes &&
        text::valid_public_text(std::string("NI").append(profile.bot_nickname), true) &&
        description_ok(profile.bot_description) &&
        (!profile.saved_language || valid_language_code(*profile.saved_language)) &&
        profile.share_limits.valid() && (!profile.user_capacity || profile.user_capacity->valid()) &&
        valid_role_welcomes(profile.role_welcomes);
}
}
