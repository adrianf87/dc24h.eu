#pragma once

#include "dc24h/api/accounts.hpp"

namespace dc24h::windows {

api::LocalHostAdministration local_host_administration(database::Options options, std::stop_token stop);

} // namespace dc24h::windows
