#include "dc24h/adc/hublist.hpp"
#include "dc24h/adc/user_list.hpp"
#include "dc24h/version.hpp"

namespace dc24h::adc {
Message hublist_information(const hub::Profile& profile, const hublist::Settings& settings,
    const hublist::Statistics& statistics, MessageType type) {
    using hublist::Field;
    auto info = hub_information(profile, false);
    info.type = type;
    const auto text = [&](Field field, std::string_view code, std::string_view value) {
        if (settings.sends(field) && !value.empty()) { info.parameters.emplace_back(code).append(value); }
    };
    const auto number = [&](Field field, std::string_view code, std::uint64_t value) {
        if (settings.sends(field)) { info.parameters.emplace_back(code).append(std::to_string(value)); }
    };
    if (!settings.address.empty()) { info.parameters.emplace_back("HH").append(settings.address); }
    text(Field::website, "WS", settings.website);
    text(Field::network, "NE", settings.network);
    text(Field::owner, "OW", settings.owner);
    text(Field::software, "AP", "dc24h.eu");
    text(Field::version, "VE", dc24h::version);
    number(Field::users, "UC", statistics.users);
    number(Field::total_share, "SS", statistics.shared_bytes);
    number(Field::total_files, "SF", statistics.shared_files);
    const auto& share = profile.share_limits.global;
    if (share.minimum != 0) { number(Field::minimum_share, "MS", static_cast<std::uint64_t>(share.minimum)); }
    if (share.maximum != 0) { number(Field::maximum_share, "XS", static_cast<std::uint64_t>(share.maximum)); }
    number(Field::maximum_users, "MC", statistics.maximum_users);
    number(Field::uptime, "UP", statistics.uptime);
    return info;
}
}
