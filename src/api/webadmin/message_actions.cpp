#include "internal.hpp"
#include "dc24h/configuration/message_actions.hpp"

#include <nlohmann/json.hpp>

namespace dc24h::api {
namespace {

std::string template_check_reply(const hub::MessageActionSource& source, const hub::Profile& profile) {
    const auto result = configuration::check_message_action(source);
    if (result.warnings.empty()) { return std::string(profile.message("No template warnings.")); }
    auto reply = source.rule.command;
    for (const auto& warning : result.warnings) {
        const auto field = warning.field == "sender" ? "Sender label" :
            (warning.field == "text" ? "Message text" : "Message source");
        reply.append("\n").append(profile.message(field));
        if (!warning.country.empty()) { reply.append(" (").append(warning.country).append(")"); }
        reply.append(" - ").append(profile.message(warning.description));
        if (!warning.variable.empty()) { reply.append(" %[").append(warning.variable).append("]"); }
    }
    if (result.truncated) { reply.append("\n").append(profile.message("Additional template warnings were omitted.")); }
    return reply;
}

} // namespace

std::string message_actions_reply(const admin::HubCommandJob& job, database::Connection& connection,
                                  configuration::HubProfile& profile) {
    auto input = std::string_view(job.input);
    const auto operation = webadmin_detail::word(input);
    const auto current = profile.get();
    const auto t = [&](std::string_view text) { return current->message(text); };
    const auto* actions = current->message_actions.get();
    const auto no_arguments = [&] { return input.find_first_not_of(' ') == input.npos; };
    if ((operation.empty() || operation == "list") && no_arguments()) {
        if (!actions || actions->empty()) { return std::string(t("No message actions.")); }
        std::string reply;
        for (const auto& [name, source] : *actions) {
            auto line = name;
            if (source.rule.is_paused()) { line.append("  (").append(t("Paused")).append(")"); }
            if (!source.rule.description.empty()) { line.append("  ").append(source.rule.description); }
            webadmin_detail::append_line(reply, line);
        }
        return reply;
    }
    if (operation == "help" && no_arguments()) {
        return std::string(t("Add flag values to combine 2 for PM, 4 for login, 8 for help, 16 for text, 32 for variables, 64 for broadcast, 128 for paused, 256 for optional broadcasts, and 512 for topic changes."))
            .append("\n").append(t("Flag 1024 selects the broadcast file by recipient country when the file name contains %[CC]."))
            .append("\n").append(t("A timer uses interval_seconds and requires broadcast. Use 0 to turn the timer off."))
            .append("\n").append(t("Set schedule_window to UTC hours such as 08:00-22:00 or append @MO,WE to pick opening days."))
            .append("\n").append(t("Copy the JSON from !messages get to edit an existing action."))
            .append("\n").append(t("Use !messages preview <command> [arguments] to render an action privately."))
            .append("\n").append(t("Use !messages preview-timer <command> to preview the scheduled message."))
            .append("\n").append(t("Use !messages preview-topic <command> [topic] to preview a topic announcement."))
            .append("\n").append(t("Use !messages preview-country <command> <country code> to preview a localized broadcast."))
            .append("\n").append(t("Use !messages run-timer <command> to send a scheduled message now."))
            .append("\n").append(t("Use !messages status [command] to see live execution details."))
            .append("\n").append(t("Use !messages pause <command> or !messages resume <command>."))
            .append("\n").append(t("Use !messages copy <source> <command> to create a paused copy."))
            .append("\n").append(t("Use !messages check <command> to find template warnings."))
            .append("\n").append(t("Use !messages check-draft <JSON> to check a draft."))
            .append("\n").append(t("Use !messages reload-source <command> to reload the files for one action."))
            .append("\n").append(t("Wrap each variable name in %[ and ]."))
            .append("\n").append(t("User variables")).append("  NICK CLASS CLASSNAME CC CN CITY IP HOST TLS CLI_TLS CLI_NAT MODE SHARE SHARE_EXACT")
            .append("\n").append(t("Hub variables")).append("  HUBNAME HUBTOPIC HUBDESC USERS MAX_USERS FREE_USER_SLOTS USERS_ACTIVE USERS_PASSIVE USERSPEAK TOTAL_SHARE TOTAL_FILES SHAREPEAK UPTIME VERSION VERSION_DATE")
            .append("\n").append(t("Command variables")).append("  PARALL PAR1 END1")
            .append("\n").append(t("Date and time (UTC)")).append("  DD MM YY HH mm ss");
    }
    if (operation == "pause" || operation == "resume") {
        if (!profile.profile_editable()) { return std::string(t("Message actions are read-only.")); }
        const auto command = hub::canonical_message_command(webadmin_detail::word(input));
        if (!no_arguments() || !hub::valid_message_command(command)) {
            return std::string(t("Use !messages pause <command> or !messages resume <command>."));
        }
        if (!actions || !actions->contains(command)) { return std::string(t("Message action not found.")); }
        const auto revision = configuration::message_actions_revision(actions);
        const bool paused = operation == "pause";
        webadmin_detail::write_hub_setting(connection, job.actor.account_id.value(), [&] {
            profile.set_message_action_paused(command, paused, revision);
        });
        return std::string(t(paused ? "Message action paused." : "Message action resumed."));
    }
    if (operation == "copy") {
        if (!profile.profile_editable()) { return std::string(t("Message actions are read-only.")); }
        const auto source = hub::canonical_message_command(webadmin_detail::word(input));
        const auto command = hub::canonical_message_command(webadmin_detail::word(input));
        if (!no_arguments() || !hub::valid_message_command(source) || !hub::valid_message_command(command)) {
            return std::string(t("Use !messages copy <source> <command> to create a paused copy."));
        }
        if (!actions || !actions->contains(source)) { return std::string(t("Message action not found.")); }
        const auto revision = configuration::message_actions_revision(actions);
        webadmin_detail::write_hub_setting(connection, job.actor.account_id.value(), [&] {
            profile.copy_message_action(source, command, revision);
        });
        return std::string(t("Paused message action copy saved."));
    }
    if (operation == "reload-source") {
        if (!profile.profile_editable()) { return std::string(t("Message actions are read-only.")); }
        const auto command = hub::canonical_message_command(webadmin_detail::word(input));
        if (!no_arguments() || !hub::valid_message_command(command)) {
            return std::string(t("Use !messages reload-source <command>."));
        }
        if (!actions || !actions->contains(command)) { return std::string(t("Message action not found.")); }
        if (actions->at(command).rule.flags & hub::inline_text) { return std::string(t("This message action has no server file.")); }
        const auto revision = configuration::message_actions_revision(actions);
        webadmin_detail::write_hub_setting(connection, job.actor.account_id.value(), [&] {
            profile.reload_message_action_source(command, revision);
        });
        return std::string(t("Message source reloaded."));
    }
    if (operation == "get" || operation == "check") {
        const auto key = hub::canonical_message_command(webadmin_detail::word(input));
        if (no_arguments()) {
            if (actions) {
                if (const auto found = actions->find(key); found != actions->end()) {
                    return operation == "get" ? configuration::message_action_json(found->second.rule).dump() :
                        template_check_reply(found->second, *current);
                }
            }
            return std::string(t("Message action not found."));
        }
    }
    if (operation == "check-draft") {
        if (!profile.profile_editable()) { return std::string(t("Message actions are read-only.")); }
        if (no_arguments()) { return std::string(t("Use !messages check-draft <JSON> to check a draft.")); }
        return template_check_reply(profile.inspect_message_action(configuration::parse_message_action_line(input)), *current);
    }
    if (operation == "add" || operation == "set" || operation == "delete") {
        if (!profile.profile_editable()) { return std::string(t("Message actions are read-only.")); }
        std::optional<hub::MessageAction> rule;
        std::string command;
        if (operation == "delete") {
            command = hub::canonical_message_command(webadmin_detail::word(input));
            if (!no_arguments() || !hub::valid_message_command(command)) { throw std::invalid_argument("Invalid command"); }
        } else {
            rule = configuration::parse_message_action_line(input);
            command = rule->command;
        }
        const auto revision = configuration::message_actions_revision(actions);
        webadmin_detail::write_hub_setting(connection, job.actor.account_id.value(), [&] {
            profile.set_message_action(command, std::move(rule), revision, operation == "add");
        });
        return std::string(t(operation == "delete" ? "Message action deleted." : "Message action saved."));
    }
    return std::string(t("Use !messages help for the available operations."));
}

} // namespace dc24h::api
