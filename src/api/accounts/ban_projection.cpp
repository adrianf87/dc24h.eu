#include "internal.hpp"

#include <algorithm>

namespace dc24h::api::accounts_detail {
using namespace accounts;

std::string ban_record_json(const bans::Record& r){
    return "{\"id\":"+json_string(std::to_string(r.id))+",\"kind\":"+json_string(bans::kind_key(r.kind))+",\"subject\":"+json_string(r.subject)+",\"reason\":"+json_string(r.reason)+
        ",\"created_at\":"+std::to_string(r.created_at)+",\"expires_at\":"+(r.expires_at?std::to_string(*r.expires_at):"null")+",\"created_by\":"+json_string(std::to_string(r.created_by))+
        ",\"revoked_at\":"+(r.revoked_at?std::to_string(*r.revoked_at):"null")+",\"revoked_by\":"+(r.revoked_by?json_string(std::to_string(*r.revoked_by)):"null")+",\"revision\":"+json_string(std::to_string(r.revision))+"}";
}

std::string ban_write_response(const bans::Record& record) {
    // A wall-clock correction can put the response clock before a committed ban event.
    const auto observed_at = std::max({bans::Directory::now(), record.created_at,
        record.revoked_at.value_or(record.created_at)});
    return response(200, "{\"maintenance\":true,\"restart_required\":false,\"observed_at\":" +
        std::to_string(observed_at) + ",\"ban\":" + ban_record_json(record) + "}");
}

} // namespace dc24h::api::accounts_detail
