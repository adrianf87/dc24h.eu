#include "commands.hpp"
#include "dc24h/adc/hub_commands.hpp"

namespace dc24h::adc {
using namespace login_detail;
using admin::HubCommand;
using logging::JsonCategory;

namespace login_detail {
constexpr HubCommandInfo hub_commands[]{
    {HubCommand::help, "!help", "!help [command]", "Show the commands you can use or help for one command."},
    {HubCommand::messages, "!messages", "!messages [list | get | add | set | delete | copy | pause | resume | status | preview | preview-timer | preview-topic | preview-country | run-timer | check | check-draft | reload-source | help]", "Manage the hub message actions."},
    {HubCommand::hubinfo, "!hubinfo", hubinfo_usage, "Show hub information, your session or live hub statistics."},
    {HubCommand::sysinfo, "!sysinfo", "!sysinfo", "Show the operating system, CPU count, memory and uptime."},
    {HubCommand::webadmin, "!webadmin", "!webadmin [get config | get <key> | set <key> [value]]", "List or edit WebAdmin settings."},
    {HubCommand::hublist, "!hublist", admin::hublist_usage, "List or edit numbered directory registration entries and their limit."},
    {HubCommand::reload, "!reload", "!reload", "Reload the hub profile, user limits, hublist, welcome, MOTD, chat policy and idle timeout."},
    {HubCommand::restart, "!restart", "!restart", "Restart the hub with the saved configuration and disconnect all hub sessions."},
    {HubCommand::banlist, "!banlist", "!banlist", "List ban records in all states."},
    {HubCommand::kick, "+kick", "+kick <nickname> [reason]", "Disconnect a user."},
    {HubCommand::warn, "+warn", "+warn <nickname> [@category] <reason>", "Warn one ready session in a private bot message."},
    {HubCommand::kickcheck, "!kickcheck", "!kickcheck <nickname>", "Preview a specific login for 30 seconds."},
    {HubCommand::kickconfirm, "!kickconfirm", "!kickconfirm <session> [@category] [reason]", "Confirm a previewed login."},
    {HubCommand::kicklater, "!kicklater", "!kicklater <nickname> [@category] <reason>", "Schedule a disconnect in 20 seconds."},
    {HubCommand::kickcancel, "!kickcancel", "!kickcancel", "Cancel your scheduled disconnect."},
    {HubCommand::kickwatch, "!kickwatch", "!kickwatch <nickname> <reason>", "Warn and observe public chat flood for 60 seconds."},
    {HubCommand::modstatus, "!modstatus", "!modstatus <kick|ban> <id>", "Check your saved moderation decision privately."},
    {HubCommand::kickpause, "+kickpause", "+kickpause <nickname> <120|300|900> [reason]", "Block the selected identity briefly."},
    {HubCommand::mute, "+mute", "+mute <nickname> [public|private|all]", "Mute a user's chat for this session."},
    {HubCommand::unmute, "+unmute", "+unmute <nickname> [public|private|all]", "Restore a user's chat for this session."},
    {HubCommand::ban, "+ban", "+ban <nick|account:id|cid:CID|ip:address> [reason]", "Create a permanent ban."},
    {HubCommand::tempban, "+tempban", "+tempban <nick|account:id|cid:CID|ip:address> <seconds> [reason]", "Create a temporary ban."},
    {HubCommand::unban, "+unban", "+unban <ban-id>", "Revoke a ban by its record ID."},
};

std::string_view hub_command_name(HubCommand command) noexcept {
    const auto found = std::ranges::find(hub_commands, command, &HubCommandInfo::command);
    return found == std::end(hub_commands) ? std::string_view{} : found->name;
}


const HubCommandInfo* find_hub_command(const Message& message, bool to_bot) noexcept {
    if (message.kind != Command::msg || (!to_bot && message.type != MessageType::broadcast) ||
        message.parameters.empty()) { return nullptr; }
    auto text = std::string_view(message.parameters.front());
    if (text.empty() || (text.front() != '!' && text.front() != '+')) { return nullptr; }
    const auto name = text.substr(0, text.find_first_of(" \n"));
    if (to_bot && text.front() != '!' && name != "+help") { return nullptr; }
    const auto entry = std::ranges::find(hub_commands, name == "+help" ? "!help" : name, &HubCommandInfo::name);
    if (entry == std::end(hub_commands)) { return nullptr; }
    const bool mute_command = entry->command == HubCommand::mute || entry->command == HubCommand::unmute;
    if (!mute_command && name.size() < text.size() && text[name.size()] == '\n') { return nullptr; }
    if (!to_bot) {
        const auto checked = parse_msg_flags(std::span(message.parameters).subspan(1));
        const auto* flags = std::get_if<MsgFlags>(&checked);
        // Mute commands refuse all flags in their private syntax reply.
        if (!flags || (flags->private_group && !mute_command)) { return nullptr; }
    }
    return entry;
}

bool command_visible(HubCommand command, accounts::Role role, const LoginLimits& limits) noexcept {
    using security::ModerationOperation;
    switch (command) {
    case HubCommand::help: case HubCommand::hubinfo: return true;
    case HubCommand::messages: case HubCommand::sysinfo: case HubCommand::webadmin: case HubCommand::hublist: case HubCommand::reload: case HubCommand::restart:
        return role == accounts::Role::owner && limits.hub_commands != nullptr;
    case HubCommand::banlist:
        return limits.moderation && security::allows(role, security::Permission::ban_users, limits.roles);
    case HubCommand::kick: case HubCommand::warn: case HubCommand::kickcheck: case HubCommand::kickconfirm:
    case HubCommand::kicklater: case HubCommand::kickcancel: case HubCommand::kickwatch:
        return security::actor_may(ModerationOperation::kick, role, limits.roles);
    case HubCommand::modstatus:
        return limits.moderation && (security::actor_may(ModerationOperation::kick, role, limits.roles) ||
            security::actor_may(ModerationOperation::ban_cid, role, limits.roles));
    case HubCommand::mute: return security::actor_may(ModerationOperation::mute, role, limits.roles);
    case HubCommand::unmute: return security::actor_may(ModerationOperation::unmute, role, limits.roles);
    case HubCommand::ban: case HubCommand::tempban: case HubCommand::kickpause:
        return limits.moderation && security::actor_may(ModerationOperation::ban_cid, role, limits.roles);
    case HubCommand::unban:
        return limits.moderation && security::actor_may(ModerationOperation::ban_cid, role, limits.roles) &&
            security::actor_may(ModerationOperation::revoke_ban, role, limits.roles);
    }
    return false;
}

struct WebAdminHelp {
    std::string_view key, purpose;
};
constexpr WebAdminHelp webadmin_help[]{
    {"hub.name", "Display name sent to clients and hub directories."},
    {"hub.language", "Language of hub messages. Use !webadmin set język <code>, for example us or pl."},
    {"hub.description", "Public description of the hub."},
    {"hub.topic", "Public topic shown to connected clients."},
    {"hub.send_user_info", "Use 1 to send each user their connection details after login, or 0 to disable."},
    {"bot.nickname", "Nickname of the Owner bot that sends command replies. The default is dc24h.eu."},
    {"bot.description", "Public description of the command bot."},
    {"hublist.enabled", "Enable the hub directory features."},
    {"hublist.ping_enabled", "Reply to directory ADC PING requests when hublist support is enabled."},
    {"hublist.register_on_startup", "Announce to configured directories as soon as the hub is ready."},
    {"hublist.registration_interval", "Seconds between registration attempts. Use 0 to turn off timed registration."},
    {"hublist.address", "Public ADC or ADCS address of this hub sent to directories."},
    {"hublist.website", "Public website URL included in directory information."},
    {"hublist.network", "Public network name used to group affiliated hubs in directory information."},
    {"hublist.owner", "Public owner name included in directory information."},
    {"hublist.targets", "Complete directory URLs. A bulk write assigns them to positions in order."},
    {"hublist.published", "Optional fields the hub can include in directory information."},
    {"hublist.max_entries", "Maximum numbered registration entries. Change it with !hublist set max_entries <limit> or WebAdmin."},
    {"hublist.entries", "Numbered directory destinations. Edit them with !hublist or WebAdmin."},
    {"hublist.entries.address", "Directory host or a supported URL without a port. A bare host uses ADC."},
    {"hublist.entries.port", "The directory destination port from 1 to 65535."},
    {"certificates.hub", "Certificate source for the hub's ADCS listener."},
    {"certificates.webadmin", "Certificate source for the WebAdmin HTTPS listener."},
    {"tls.renewal", "Enable or disable the automatic TLS certificate renewal schedule."},
    {"webadmin.session_idle_timeout", "Seconds of inactivity before WebAdmin and its API expire the session (1-43200)."},
};

std::string share_help(const users::ShareSetting& setting) {
    std::string help = setting.field == &users::ShareRange::minimum ? "Minimum share " : "Maximum share ";
    if (setting.rank) { help.append("for ").append(accounts::role_key(accounts::role_catalog[*setting.rank])); }
    else { help += "for all roles"; }
    return help + ". Enter bytes or a unit such as GiB. Zero disables this bound.";
}

std::string user_capacity_help(const users::UserCapacityKey& setting) {
    if (!setting.rank) { return "Maximum users across all roles. Session and connection limits also apply."; }
    return "Maximum users with role " + std::string(accounts::role_key(accounts::role_catalog[*setting.rank])) +
        ". Zero disables this role's additional cap.";
}

std::string hub_help(std::string_view name, accounts::Role role, const LoginLimits& limits) {
    const auto t = [&](std::string_view text) { return limits.hub_profile.message(text); };
    std::string reply(t("Enter commands in the hub's main chat or send ! commands to the bot in a private message."));
    const auto rank = security::role_rank(role);
    const auto available = [&](const hub::MessageAction& rule) {
        return !rule.is_paused() && rank && rank >= security::role_rank(rule.minimum) && rank <= security::role_rank(rule.maximum) &&
            (!rule.interval_seconds || rank >= security::role_rank(accounts::Role::operator_));
    };
    const auto& actions = limits.hub_profile.message_actions;
    const bool owner_help = command_visible(HubCommand::webadmin, role, limits);
    if (name.empty()) {
        for (const auto& entry : hub_commands) {
            if (command_visible(entry.command, role, limits)) {
                reply.append("\n").append(entry.usage).append("  ").append(t(entry.summary));
            }
        }
        if (owner_help) { reply.append("\n!help api [key]  ").append(t("Explain WebAdmin settings.")); }
        if (actions) {
            for (const auto& [command, source] : *actions) {
                if (available(source.rule)) {
                    reply.append("\n").append(command).append("  ").append(t("Send a configured hub message."));
                }
            }
        }
        return reply;
    }
    if (owner_help) {
        if (name == "api") {
            std::string descriptions(t("WebAdmin API settings"));
            for (const auto& entry : webadmin_help) {
                descriptions.append("\n").append(entry.key).append("= ").append(t(entry.purpose));
            }
            for (const auto& setting : users::share_settings()) {
                descriptions.append("\nusers.").append(setting.key()).append("= ").append(share_help(setting));
            }
            for (const auto& setting : users::user_capacity_keys()) {
                descriptions.append("\nusers.").append(setting.name()).append("= ").append(user_capacity_help(setting));
            }
            return descriptions;
        }
        auto key = name;
        if (key.starts_with("api ")) {
            key.remove_prefix(4);
            const auto first = key.find_first_not_of(' ');
            key = first == std::string_view::npos ? std::string_view{} : key.substr(first);
        }
        if (key.ends_with('=')) { key.remove_suffix(1); }
        if (key == "język" || key == "language") { key = "hub.language"; }
        for (const auto& entry : webadmin_help) {
            if (key == entry.key) { return std::string(entry.key).append("= ").append(t(entry.purpose)); }
        }
        if (key.starts_with("users.")) {
            if (const auto setting = users::share_setting(key.substr(6))) {
                return std::string(key) + "= " + share_help(*setting);
            }
            if (const auto setting = users::user_capacity_key(key.substr(6))) {
                return std::string(key).append("= ").append(user_capacity_help(*setting))
                    .append(" ").append(t("Use default to restore the value from configuration."));
            }
        }
    }
    for (const auto& entry : hub_commands) {
        if ((name != entry.name && name != entry.name.substr(1)) || !command_visible(entry.command, role, limits)) { continue; }
        reply.append("\n").append(entry.usage).append("\n").append(t(entry.summary));
        if (entry.command == HubCommand::hubinfo) {
            reply.append("\n").append(t("motd shows the message of the day. limits shows your share limits."))
                .append("\n").append(t("session shows your connection details. chat shows current chat restrictions."))
                .append("\n").append(t("network shows the address and search reply path for your session."))
                .append("\n").append(t("capacity shows reserved and available slots. peaks shows records since hub startup."))
                .append("\n").append(t("notices [list | on [command] | off [command] | preview <command> | snooze <minutes> | reset] controls optional announcements for this session."))
                .append("\n").append(t("display [plain | standard] changes the format of hub notices for this session."));
        } else if (entry.command == HubCommand::messages) {
            reply.append("\n").append(t("Use !messages preview <command> [arguments] to render an action privately."))
                .append("\n").append(t("Use !messages preview-timer <command> to preview the scheduled message."))
                .append("\n").append(t("Use !messages preview-topic <command> [topic] to preview a topic announcement."))
                .append("\n").append(t("Use !messages run-timer <command> to send a scheduled message now."))
                .append("\n").append(t("Use !messages status [command] to see live execution details."))
                .append("\n").append(t("Use !messages pause <command> or !messages resume <command>."))
                .append("\n").append(t("Use !messages copy <source> <command> to create a paused copy."))
                .append("\n").append(t("Use !messages check <command> to find template warnings."));
        } else if (entry.command == HubCommand::webadmin) {
            reply.append("\n").append(t("!webadmin get config lists editable settings and their current values."))
                .append(" ").append(t("Use !webadmin get <key> to read one value."))
                .append(" ").append(t("Use !webadmin set <key> <value> to save it. Omit the value to clear an optional setting."))
                .append("\n").append(t("For user count limits, use !webadmin set <key> default to restore the configured value."))
                .append("\n").append(t("Set a one-hour interval with !webadmin set hublist.registration_interval 3600"))
                .append("\n").append(t("Use !webadmin set język us or !webadmin set język pl to change the hub language."))
                .append("\n").append(t("Use !help api to read descriptions of the settings."));
        } else if (entry.command == HubCommand::hublist) {
            reply.append("\n").append(t("Each entry keeps its number. Add an address and port before registration."))
                .append(" ").append(t("Delete a field by giving its saved value, or delete the entire entry by number."))
                .append(" ").append(t("Use !hublist set max_entries <limit> to change how many positions are available."));
        }
        return reply;
    }
    if (actions) {
        const auto found = actions->find(hub::canonical_message_command(name));
        if (found != actions->end() && available(found->second.rule)) {
            return found->first + "  " + std::string(t("Send a configured hub message."));
        }
    }
    return std::string(t("No help for that command. Use !help for available commands."));
}

} // namespace login_detail

bool reserved_hub_command(std::string_view canonical_name) noexcept {
    return canonical_name == "+help" ||
        std::ranges::find(login_detail::hub_commands, canonical_name, &login_detail::HubCommandInfo::name) !=
        std::end(login_detail::hub_commands);
}

} // namespace dc24h::adc
