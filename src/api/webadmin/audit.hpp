#pragma once

#include "dc24h/audit/repository.hpp"
#include "dc24h/bans/bans.hpp"
#include "dc24h/configuration/configuration.hpp"

namespace dc24h::api::webadmin_detail {

template<class Change>
void write_hub_setting(database::Connection& connection, std::uint64_t actor, Change change) {
    audit::Repository audit(connection);
    const auto event = audit.begin_configuration("configuration.write", actor, bans::Directory::now());
    try { change(); }
    catch (const configuration::WriteOutcomeUnknown&) { throw; }
    catch (...) {
        audit.finish_configuration(event, actor, false);
        throw;
    }
    try { audit.finish_configuration(event, actor, true); }
    catch (...) { throw configuration::WriteOutcomeUnknown(); }
}

} // namespace dc24h::api::webadmin_detail
