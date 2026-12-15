#include "internal.hpp"

namespace dc24h::api {
using namespace webadmin_detail;

std::string hublist_reply(const admin::HubCommandJob& job, database::Connection& connection,
    configuration::Hublist& hublist) {
    auto input = std::string_view(job.input);
    const auto action = word(input);
    if (action.empty() || (action == "list" && word(input).empty())) {
        const auto settings = hublist.get();
        std::string reply = "Hublist registration entries (max_entries=" + std::to_string(settings->max_entries) + ")";
        for (std::size_t i = 0; i < settings->max_entries; ++i) {
            const auto& entry = settings->entries[i];
            reply += "\n" + std::to_string(i + 1) + ": ";
            if (!entry) {
                reply += "empty";
                continue;
            }
            reply += "address=" + (entry->address.empty() ? "-" : entry->address) +
                " port=" + (entry->port.empty() ? "-" : std::to_string(entry->port_number()));
        }
        return reply;
    }
    if (action == "set") {
        const auto key = word(input);
        const auto limit = word(input);
        if (key != "max_entries" || limit.empty() || !word(input).empty()) { return std::string(admin::hublist_usage); }
        if (!hublist.editable()) { return "Hublist entries are read-only. Configure the hublist settings file for edits."; }
        write_hub_setting(connection, job.actor.account_id.value(), [&] {
            hublist.edit([&](auto& settings) { hublist::apply_setting(settings, "hublist", key, limit); });
        });
        return "Saved hublist.max_entries=" + std::string(limit);
    }
    const auto slot = word(input);
    const auto field = word(input);
    const auto value = word(input);
    if ((action != "add" && action != "del") || slot.empty() ||
        (!field.empty() && (value.empty() || (field != "address" && field != "port"))) || !word(input).empty()) {
        return std::string(admin::hublist_usage);
    }
    if (!hublist.editable()) { return "Hublist entries are read-only. Configure the hublist settings file for edits."; }
    write_hub_setting(connection, job.actor.account_id.value(), [&] {
        hublist.edit([&](auto& settings) {
            if (!hublist::edit_entry(settings, action, slot, field.empty() ? "entry" : field, value)) {
                throw configuration::StaleReview();
            }
        });
    });
    if (action == "del" && field.empty()) { return "Deleted hublist entry " + std::string(slot); }
    return "Saved hublist entry " + std::string(slot);
}

} // namespace dc24h::api
