#include "internal.hpp"
#include "dc24h/adc/hub_commands.hpp"
#include "dc24h/security/roles.hpp"
#include "dc24h/configuration/message_actions.hpp"

#include <nlohmann/json.hpp>

#include <limits>

namespace dc24h::configuration {
using namespace detail;

HubProfile::HubProfile(const Settings& settings, std::string_view default_language)
    : filename_(settings.hub_profile_file.empty() ? settings.hub_name_file : settings.hub_profile_file),
      language_directory_(settings.hub_language_directory),
      default_language_(default_language),
      full_profile_(!settings.hub_profile_file.empty()) {
    auto loaded = load_initial_profile(settings, default_language_);
    current_ = std::make_shared<const hub::Profile>(std::move(loaded.profile));
    file_bytes_ = std::move(loaded.file_bytes);
}

std::shared_ptr<const hub::Profile> HubProfile::get() const noexcept { return std::atomic_load(&current_); }

void HubProfile::assign_user_limit_revision(hub::Profile& next, const hub::Profile& previous) {
    next.user_limit_revision = previous.user_limit_revision;
    if (next.user_capacity != previous.user_capacity) {
        if (next.user_limit_revision == std::numeric_limits<std::uint64_t>::max()) {
            throw std::overflow_error("User limit revision exhausted");
        }
        ++next.user_limit_revision;
    }
}

void HubProfile::assign_message_action_generations(hub::Profile& next, const hub::Profile& previous) {
    next.message_action_generation = previous.message_action_generation;
    if (!next.message_actions || next.message_actions == previous.message_actions) { return; }
    const auto generation = [&] {
        if (next.message_action_generation == std::numeric_limits<std::uint64_t>::max()) {
            throw std::overflow_error("Message action generations exhausted");
        }
        return ++next.message_action_generation;
    };
    const auto* old_actions = previous.message_actions.get();
    auto actions = *next.message_actions;
    for (auto& [name, source] : actions) {
        const hub::MessageActionSource* old = nullptr;
        if (old_actions) {
            if (const auto found = old_actions->find(name); found != old_actions->end()) { old = &found->second; }
        }
        if (!old) {
            source.lifetime_generation = generation();
            source.schedule_generation = source.lifetime_generation;
        } else {
            source.lifetime_generation = old->lifetime_generation;
            const bool same_schedule = source.rule.interval_seconds == old->rule.interval_seconds &&
                source.rule.schedule_window == old->rule.schedule_window &&
                source.rule.is_paused() == old->rule.is_paused();
            source.schedule_generation = same_schedule ? old->schedule_generation : generation();
        }
    }
    if (old_actions && actions == *old_actions) {
        next.message_actions = previous.message_actions;
    } else {
        next.message_actions = std::make_shared<const hub::MessageActions>(std::move(actions));
    }
}

std::vector<std::string> HubProfile::language_codes() const {
    std::vector<std::string> codes{std::string(hub::default_language)};
    if (language_directory_.empty()) { return codes; }
    std::error_code error;
    for (fs::directory_iterator item(file_path(language_directory_), error), end; !error && item != end; item.increment(error)) {
        const auto code = path_text_utf8(item->path().filename());
        if (code == hub::default_language || !hub::valid_language_code(code)) { continue; }
        try {
            (void)load_hub_language(language_directory_, code);
            codes.push_back(code);
        } catch (const std::invalid_argument&) { continue; }
    }
    std::sort(codes.begin() + 1, codes.end());
    return codes;
}

void HubProfile::set_language(std::string_view code, std::string_view expected) {
    if (!profile_editable()) { throw std::invalid_argument("Hub language is read-only"); }
    edit([&](auto& profile) {
        if (!expected.empty() && expected != profile.language_code()) { throw StaleReview(); }
        try { profile.language_pack = load_hub_language(language_directory_, code); }
        catch (const std::invalid_argument&) {
            if (code != hub::default_language) { throw; }
            profile.language_pack.reset();
        }
        profile.saved_language = code;
    });
}

std::shared_ptr<const hub::Profile> HubProfile::set_role_welcome(accounts::Role role, std::string_view message,
                                                                std::string_view expected) {
    const auto index = security::role_rank(role);
    if (!profile_editable() || !index) { throw std::invalid_argument("Invalid welcome role or read-only profile"); }
    if (!message.empty() && !hub::valid_role_welcome(message)) { throw std::invalid_argument("Invalid role welcome message"); }
    return edit([&](auto& profile) {
        auto& current = profile.role_welcomes[*index];
        if ((current ? std::string_view(*current) : std::string_view{}) != expected) { throw StaleReview(); }
        if (message.empty()) {
            current.reset();
        } else {
            current = message;
        }
    });
}

std::shared_ptr<const hub::Profile> HubProfile::set_message_action(std::string_view command,
        std::optional<hub::MessageAction> rule, std::string_view expected, bool create) {
    if (!hub::valid_message_command(command) || (create && !rule) || (rule && rule->command != command)) {
        throw std::invalid_argument("Invalid message action");
    }
    if (rule) { *rule = parse_message_action(message_action_json(*rule)); }
    return edit_message_actions(expected, [&](auto& actions) {
        const auto existing = actions.find(command);
        if ((create && existing != actions.end()) || (!create && existing == actions.end())) { throw StaleReview(); }
        if (rule) {
            if (actions.size() >= hub::max_message_actions && create) { throw std::invalid_argument("Too many message actions"); }
            actions.insert_or_assign(std::string(command), load_message_action(std::move(*rule), filename_, true));
        } else {
            actions.erase(existing);
        }
    });
}

std::shared_ptr<const hub::Profile> HubProfile::set_message_action_paused(std::string_view command, bool paused,
        std::string_view expected) {
    if (!hub::valid_message_command(command)) { throw std::invalid_argument("Invalid message action"); }
    return edit_message_actions(expected, [&](auto& actions) {
        const auto found = actions.find(command);
        if (found == actions.end()) { throw StaleReview(); }
        auto& flags = found->second.rule.flags;
        flags = paused ? flags | hub::paused : flags & ~hub::paused;
    });
}

std::shared_ptr<const hub::Profile> HubProfile::copy_message_action(std::string_view source, std::string_view command,
        std::string_view expected) {
    if (!hub::valid_message_command(source) || !hub::valid_message_command(command) || adc::reserved_hub_command(command)) {
        throw std::invalid_argument("Invalid message action name");
    }
    return edit_message_actions(expected, [&](auto& actions) {
        const auto found = actions.find(source);
        if (found == actions.end() || actions.contains(command)) { throw StaleReview(); }
        if (actions.size() >= hub::max_message_actions) { throw std::invalid_argument("Too many message actions"); }
        auto copy = found->second;
        copy.rule.command = command;
        copy.rule.flags |= hub::paused;
        actions.emplace(std::string(command), std::move(copy));
    });
}

hub::MessageActionSource HubProfile::inspect_message_action(hub::MessageAction rule) const {
    if (!profile_editable()) { throw std::invalid_argument("Message actions are read-only"); }
    return load_message_action(parse_message_action(message_action_json(rule)), filename_, false);
}

std::shared_ptr<const hub::Profile> HubProfile::reload_message_action_source(std::string_view command,
                                                                            std::string_view expected) {
    if (!profile_editable() || !hub::valid_message_command(command)) { throw std::invalid_argument("Invalid message action"); }
    std::lock_guard lock(write_mutex_);
    const auto previous = get();
    const auto* actions = previous->message_actions.get();
    if (!actions || message_actions_revision(actions) != expected) { throw StaleReview(); }
    const auto found = actions->find(command);
    if (found == actions->end()) { throw StaleReview(); }
    const auto& existing = found->second;
    if (existing.rule.flags & hub::inline_text) { throw std::invalid_argument("Message action has no server file"); }
    auto replacement = load_message_action(existing.rule, filename_, true);
    if (replacement.files == existing.files) { return previous; }
    replacement.lifetime_generation = existing.lifetime_generation;
    replacement.schedule_generation = existing.schedule_generation;
    auto updated = *previous;
    auto loaded = *actions;
    loaded.at(found->first) = std::move(replacement);
    updated.message_actions = std::make_shared<const hub::MessageActions>(std::move(loaded));
    auto published = std::make_shared<const hub::Profile>(std::move(updated));
    std::atomic_store(&current_, published);
    return published;
}

std::shared_ptr<const hub::Profile> HubProfile::edit_message_actions(std::string_view expected,
        const std::function<void(hub::MessageActions&)>& change) {
    if (!profile_editable()) { throw std::invalid_argument("Message actions are read-only"); }
    return edit([&](auto& profile) {
        const auto* current = profile.message_actions.get();
        if (message_actions_revision(current) != expected) { throw StaleReview(); }
        auto actions = current ? *current : hub::MessageActions{};
        change(actions);
        if (current && actions == *current) { return; }
        profile.message_actions = actions.empty() ? nullptr : std::make_shared<const hub::MessageActions>(std::move(actions));
    });
}

void HubProfile::update(hub::Profile profile) {
    edit([&](auto& current) { current = std::move(profile); });
}

std::shared_ptr<const hub::Profile> HubProfile::edit(const std::function<void(hub::Profile&)>& change) {
    if (!editable()) { throw std::invalid_argument("Hub profile is read-only"); }
    std::lock_guard lock(write_mutex_);
    const auto previous = get();
    auto profile = *previous;
    change(profile);
    if (!hub::valid_profile(profile)) { throw std::invalid_argument("Invalid hub profile update"); }
    if (profile.failover_addresses != previous->failover_addresses) {
        throw std::invalid_argument("Failover addresses must be changed in the hub configuration");
    }
    if (!full_profile_ && (profile.description != previous->description || profile.topic != previous->topic ||
        profile.bot_nickname != previous->bot_nickname || profile.bot_description != previous->bot_description ||
        profile.share_limits != previous->share_limits || profile.user_capacity != previous->user_capacity ||
        profile.default_send_user_info != previous->default_send_user_info ||
        profile.saved_send_user_info != previous->saved_send_user_info ||
        profile.saved_language != previous->saved_language || profile.language_pack != previous->language_pack ||
        profile.role_welcomes != previous->role_welcomes || profile.message_actions != previous->message_actions)) {
        throw std::invalid_argument("Only the hub name is editable");
    }
    assign_user_limit_revision(profile, *previous);
    assign_message_action_generations(profile, *previous);
    auto updated = std::make_shared<const hub::Profile>(std::move(profile));
    auto bytes = full_profile_ ? "name=" + updated->name + "\ndescription=" + updated->description +
        "\ntopic=" + updated->topic + "\nbot_nickname=" + updated->bot_nickname +
        "\nbot_description=" + updated->bot_description + '\n' : updated->name + '\n';
    if (full_profile_) {
        if (const auto saved = updated->saved_send_user_info) {
            bytes += *saved ? "send_user_info=1\n" : "send_user_info=0\n";
        }
        if (updated->saved_language) { bytes += "language=" + *updated->saved_language + '\n'; }
        for (const auto& setting : users::share_settings()) {
            bytes.append("users.").append(setting.key()).append("=").append(std::to_string(setting.value(updated->share_limits))).append("\n");
        }
        if (updated->user_capacity) {
            for (const auto& key : users::user_capacity_keys()) {
                if (const auto saved = key.limit(*updated->user_capacity).saved) {
                    bytes.append("users.").append(key.name()).append("=").append(std::to_string(*saved)).append("\n");
                }
            }
        }
        for (std::size_t index = 0; index < accounts::role_catalog.size(); ++index) {
            if (const auto& message = updated->role_welcomes[index]) {
                bytes.append(hub::role_welcome_key_prefix).append(accounts::role_key(accounts::role_catalog[index]))
                    .append("=").append(*message).append("\n");
            }
        }
    }
    if (full_profile_ && updated->message_actions) {
        for (const auto& [name, action] : *updated->message_actions) {
            bytes.append(hub::message_action_key).append(message_action_json(action.rule).dump()).append("\n");
        }
    }
    try { persist_live_file(filename_, bytes, file_bytes_); }
    catch (const WriteOutcomeUnknown&) {
        file_bytes_ = std::move(bytes);
        std::atomic_store(&current_, std::move(updated));
        throw;
    }
    file_bytes_ = std::move(bytes);
    std::atomic_store(&current_, updated);
    return updated;
}

} // namespace dc24h::configuration
