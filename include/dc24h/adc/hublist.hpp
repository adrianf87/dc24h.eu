#pragma once

#include "dc24h/adc/parser.hpp"
#include "dc24h/hub/profile.hpp"
#include "dc24h/hublist/settings.hpp"

namespace dc24h::adc {
[[nodiscard]] Message hublist_information(const hub::Profile& profile, const hublist::Settings& settings,
    const hublist::Statistics& statistics, MessageType type = MessageType::info);
}
