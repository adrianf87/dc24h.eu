#include "internal.hpp"

namespace dc24h::api::webadmin_detail {

namespace {
constexpr std::array profile_fields{
    std::pair{"hub.name", &hub::Profile::name},
    std::pair{"hub.description", &hub::Profile::description},
    std::pair{"hub.topic", &hub::Profile::topic},
    std::pair{"bot.nickname", &hub::Profile::bot_nickname},
    std::pair{"bot.description", &hub::Profile::bot_description},
};
} // namespace

std::string webadmin_values(const configuration::HubProfile& profile, const configuration::Hublist& hublist,
    std::string_view key) {
    std::string result;
    const auto add = [&](std::string_view name, std::string_view value) {
        if (key.empty() || key == name) { append_line(result, std::string(name) + '=' + std::string(value)); }
    };
    const auto current = profile.get();
    for (const auto& [name, field] : profile_fields) {
        if (profile.profile_editable() || (!key.empty() && std::string_view(name).starts_with("bot.")) ||
            (profile.editable() && field == &hub::Profile::name)) {
            add(name, current.get()->*field);
        }
    }
    add(hub_language_setting, current->language_code());
    if (profile.profile_editable() || !key.empty()) {
        add(send_user_info, current->send_user_info() ? "1" : "0");
        for (const auto& setting : users::share_settings()) {
            add(std::string(users_prefix) + setting.key(), std::to_string(setting.value(current->share_limits)));
        }
        if (current->user_capacity) {
            for (const auto& setting : users::user_capacity_keys()) {
                add(std::string(users_prefix) + setting.name(), std::to_string(setting.limit(*current->user_capacity).value()));
            }
        }
    }
    if (hublist.editable()) {
        const auto s = hublist.get();
        add("hublist.enabled", s->enabled ? "on" : "off");
        add("hublist.ping_enabled", s->ping_enabled ? "on" : "off");
        add("hublist.register_on_startup", s->register_on_startup ? "on" : "off");
        add("hublist.registration_interval", std::to_string(s->registration_interval));
        add("hublist.max_entries", std::to_string(s->max_entries));
        add("hublist.address", s->address);
        add("hublist.website", s->website);
        add("hublist.network", s->network);
        add("hublist.owner", s->owner);
        std::string targets, published;
        const auto add_word = [](std::string& list, std::string_view item) {
            if (!list.empty()) { list += ' '; }
            list += item;
        };
        for (const auto& target : s->targets()) { add_word(targets, target); }
        for (std::size_t i = 0; i < hublist::publish_fields.size(); ++i) {
            if (s->sends(static_cast<hublist::Field>(i))) { add_word(published, hublist::publish_fields[i]); }
        }
        add("hublist.targets", targets);
        add("hublist.published", published);
    }
    return result;
}

void edit_hub_settings(configuration::HubProfile& profile, configuration::Hublist& hublist,
    std::string_view key, std::string_view value) {
    if (key == send_user_info) {
        const auto enabled = hub::parse_send_user_info(value);
        if (!enabled) { throw std::invalid_argument("send_user_info must be 0 or 1"); }
        profile.edit([&](auto& current) { current.saved_send_user_info = enabled; });
        return;
    }
    if (key.starts_with(users_prefix)) {
        const auto name = key.substr(users_prefix.size());
        if (const auto share = users::share_setting(name)) {
            const auto bytes = users::parse_share_size(value);
            profile.edit([&](auto& current) { share->set(current.share_limits, bytes); });
        } else if (const auto capacity = users::user_capacity_key(name)) {
            const auto maximum = capacity->parse_override(value);
            profile.edit([&](auto& current) { capacity->set(current.user_capacity.value(), maximum); });
        } else {
            throw std::invalid_argument("Invalid user limit key");
        }
        return;
    }
    for (const auto& [name, field] : profile_fields) {
        if (key == name) {
            profile.edit([&](auto& current) { current.*field = value; });
            return;
        }
    }
    const auto field = key.substr(hublist_prefix.size());
    hublist.edit([&](auto& current) {
        if (field == "published") { hublist::set_published(current, value); }
        else if (field == "address" || field == "website" || field == "network" || field == "owner") {
            hublist::apply_setting(current, "hublist.identity", field, value);
        } else { hublist::apply_setting(current, "hublist", field, value); }
    });
}

} // namespace dc24h::api::webadmin_detail
