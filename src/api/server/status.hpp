#pragma once

#include "dc24h/api/server.hpp"

namespace dc24h::api::server_detail {

struct ApiCounters {
    std::uint64_t rate_pauses{}, resource_pauses{}, uid_rejected{}, capacity_rejected{};
    std::uint64_t pre_auth_evicted{}, pre_auth_timeouts{}, authentication_rejected{};
    std::uint64_t worker_failures{}, worker_restarts{}, token_reloads{}, token_reload_failures{};
};

std::string status_json(const Snapshot& value, const ApiCounters* api = nullptr);

} // namespace dc24h::api::server_detail
