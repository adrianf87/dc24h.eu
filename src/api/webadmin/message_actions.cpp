#include "internal.hpp"
#include "dc24h/configuration/message_actions.hpp"

#include <nlohmann/json.hpp>

namespace dc24h::api {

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
            webadmin_detail::append_line(reply, source.rule.description.empty() ? name : name + "  " + source.rule.description);
        }
        return reply;
    }
    if (operation == "help" && no_arguments()) {
        return std::string(t("Add flag values to combine 2 for PM, 4 for login, 8 for help, 16 for text, 32 for variables, and 64 for broadcast."))
            .append("\n").append(t("A timer uses interval_seconds and requires broadcast. Use 0 to turn the timer off."))
            .append("\n").append(t("Copy the JSON from !messages get to edit an existing action."))
            .append("\n").append(t("Use !messages preview <command> [arguments] to render an action privately."))
            .append("\n").append(t("Wrap each variable name in %[ and ]."))
            .append("\n").append(t("User variables")).append("  NICK CLASS CLASSNAME CC CN CITY IP HOST TLS CLI_TLS CLI_NAT MODE SHARE SHARE_EXACT")
            .append("\n").append(t("Hub variables")).append("  HUBNAME HUBTOPIC HUBDESC USERS USERS_ACTIVE USERS_PASSIVE USERSPEAK TOTAL_SHARE SHAREPEAK UPTIME VERSION VERSION_DATE")
            .append("\n").append(t("Command variables")).append("  PARALL PAR1 END1")
            .append("\n").append(t("Date and time (UTC)")).append("  DD MM YY HH mm ss");
    }
    if (operation == "get") {
        const auto key = hub::canonical_message_command(webadmin_detail::word(input));
        if (no_arguments()) {
            if (actions) {
                if (const auto found = actions->find(key); found != actions->end()) {
                    return configuration::message_action_json(found->second.rule).dump();
                }
            }
            return std::string(t("Message action not found."));
        }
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
    return std::string(t("Use !messages list, get <command>, add <JSON>, set <JSON>, delete <command>, preview <command> [arguments], or help."));
}

} // namespace dc24h::api
