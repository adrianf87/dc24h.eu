#include "internal.hpp"
#include "dc24h/security/roles.hpp"
#include "dc24h/configuration/message_actions.hpp"

namespace dc24h::configuration::detail {

std::shared_ptr<const hub::LanguagePack> load_hub_language(const std::string& directory, std::string_view code) {
    if (!hub::valid_language_code(code)) { throw std::invalid_argument("Invalid hub language code"); }
    const bool english = code == hub::default_language;
    const auto folder = file_path(directory) / file_path(code);
    std::error_code error;
    if (directory.empty() || !fs::is_directory(fs::symlink_status(folder, error))) {
        if (english) { return {}; }
        throw std::invalid_argument("Hub language pack is unavailable");
    }
    const auto bytes = read_file(path_text_utf8(folder / "messages.tsv"), english);
    if (english && bytes.empty()) { return {}; }
    auto remaining = text::without_utf8_bom(bytes);
    auto pack = std::make_shared<hub::LanguagePack>();
    pack->code = code;
    while (!remaining.empty()) {
        const auto end = remaining.find('\n');
        auto line = remaining.substr(0, end);
        remaining.remove_prefix(end == std::string_view::npos ? remaining.size() : end + 1);
        if (line.ends_with('\r')) { line.remove_suffix(1); }
        if (line.empty() || line.starts_with('#')) { continue; }
        const auto delimiter = line.find('\t');
        if (delimiter == std::string_view::npos) { throw std::invalid_argument("Invalid hub language entry"); }
        const auto source = line.substr(0, delimiter);
        const auto translation = line.substr(delimiter + 1);
        if (source.empty() || translation.empty() || source.size() > 512 || translation.size() > 512 ||
            !text::valid_public_text(source) || !text::valid_public_text(translation) ||
            !pack->messages.emplace(source, translation).second) {
            throw std::invalid_argument("Invalid or duplicate hub language entry");
        }
    }
    if (!english && pack->messages.empty()) { throw std::invalid_argument("Empty hub language pack"); }
    return pack;
}

LoadedProfile load_initial_profile(const Settings& settings, std::string_view default_language) {
    const auto& filename = hub_profile_path(settings);
    LoadedProfile loaded{settings.hub_profile, {}};
    auto& profile = loaded.profile;
    profile.user_capacity.emplace(settings.network.users);
    profile.user_capacity->global.configured_is_ceiling = settings.max_users_from_cli;
    if (!settings.hub_profile_file.empty()) {
        loaded.file_bytes = read_file(filename);
        auto remaining = text::without_utf8_bom(loaded.file_bytes);
        const auto field = [&](std::string_view prefix, bool last = false) {
            if (!remaining.starts_with(prefix)) { throw std::invalid_argument("Invalid saved hub profile"); }
            const auto end = remaining.find('\n');
            if (end == std::string_view::npos && !last) { throw std::invalid_argument("Incomplete saved hub profile"); }
            auto value = remaining.substr(prefix.size(), end == std::string_view::npos ? end : end - prefix.size());
            if (value.ends_with('\r')) { value.remove_suffix(1); }
            remaining.remove_prefix(end == std::string_view::npos ? remaining.size() : end + 1);
            return std::string(value);
        };
        profile.name = field("name=");
        profile.description = field("description=");
        profile.topic = field("topic=", true);
        if (remaining.starts_with("bot_nickname=")) {
            profile.bot_nickname = field("bot_nickname=");
            profile.bot_description = field("bot_description=", true);
        }
        if (remaining.starts_with("send_user_info=")) {
            profile.saved_send_user_info = send_user_info_value(field("send_user_info=", true));
        }
        if (remaining.starts_with("language=")) {
            auto code = field("language=", true);
            if (!hub::valid_language_code(code)) { throw std::invalid_argument("Invalid saved hub language code"); }
            profile.saved_language = std::move(code);
        }
        profile.role_welcomes = {};
        std::unordered_set<std::string_view> user_keys;
        hub::MessageActions actions;
        while (!remaining.empty()) {
            const auto end = remaining.find('\n');
            const auto line = remaining.substr(0, end);
            remaining.remove_prefix(end == std::string_view::npos ? remaining.size() : end + 1);
            const auto equal = line.find('=');
            if (equal == std::string_view::npos) {
                throw std::invalid_argument("Unexpected content in saved hub profile");
            }
            const auto key_name = line.substr(0, equal);
            auto value = line.substr(equal + 1);
            if (value.ends_with('\r')) { value.remove_suffix(1); }
            if (line.starts_with(hub::message_action_key)) {
                auto rule = parse_message_action_line(value);
                auto command = rule.command;
                if (actions.size() >= hub::max_message_actions || actions.contains(command)) {
                    throw std::invalid_argument("Too many or duplicate saved message actions");
                }
                actions.emplace(std::move(command), load_message_action(std::move(rule), filename, false));
                continue;
            }
            if (key_name.starts_with(hub::role_welcome_key_prefix)) {
                const auto role = accounts::parse_role(key_name.substr(hub::role_welcome_key_prefix.size()));
                const auto index = role ? security::role_rank(*role) : std::nullopt;
                if (!index || profile.role_welcomes[*index]) {
                    throw std::invalid_argument("Invalid or duplicate saved welcome role");
                }
                profile.role_welcomes[*index] = value;
                continue;
            }
            if (!key_name.starts_with("users.")) {
                throw std::invalid_argument("Unexpected content in saved hub profile");
            }
            const auto key = key_name.substr(6);
            if (!user_keys.insert(key).second) { throw std::invalid_argument("Duplicate saved user limit key"); }
            if (const auto share = users::share_setting(key)) {
                share->set(profile.share_limits, users::parse_share_size(value));
            } else if (const auto capacity = users::user_capacity_key(key)) {
                capacity->set(*profile.user_capacity, capacity->parse(value));
            } else {
                throw std::invalid_argument("Invalid saved user limit key");
            }
        }
        profile.message_actions = actions.empty() ? nullptr : std::make_shared<const hub::MessageActions>(std::move(actions));
    } else if (!filename.empty()) {
        loaded.file_bytes = read_file(filename);
        profile.name = loaded.file_bytes;
        if (profile.name.starts_with(text::utf8_bom)) { profile.name.erase(0, text::utf8_bom.size()); }
        if (profile.name.ends_with('\n')) {
            profile.name.pop_back();
            if (profile.name.ends_with('\r')) { profile.name.pop_back(); }
        }
    }
    if (!hub::valid_profile(profile)) { throw std::invalid_argument("Invalid saved hub profile"); }
    try { profile.language_pack = load_hub_language(settings.hub_language_directory,
        profile.saved_language ? std::string_view(*profile.saved_language) : default_language); }
    catch (const std::invalid_argument&) { profile.language_pack.reset(); }
    return loaded;
}

} // namespace dc24h::configuration::detail
