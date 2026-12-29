#include "internal.hpp"

namespace dc24h::api::accounts_detail {
using namespace accounts;

std::string ban_record_json(const bans::Record& r){
    return "{\"id\":"+json_string(std::to_string(r.id))+",\"kind\":"+json_string(bans::kind_key(r.kind))+",\"subject\":"+json_string(r.subject)+",\"reason\":"+json_string(r.reason)+
        ",\"created_at\":"+std::to_string(r.created_at)+",\"expires_at\":"+(r.expires_at?std::to_string(*r.expires_at):"null")+",\"created_by\":"+json_string(std::to_string(r.created_by))+
        ",\"revoked_at\":"+(r.revoked_at?std::to_string(*r.revoked_at):"null")+",\"revoked_by\":"+(r.revoked_by?json_string(std::to_string(*r.revoked_by)):"null")+",\"revision\":"+json_string(std::to_string(r.revision))+"}";
}

std::string ban_write_response(const bans::Record& record) {
    const auto now = bans::Directory::now();
    return response(200, "{\"maintenance\":true,\"restart_required\":false,\"observed_at\":" +
        std::to_string(now) + ",\"ban\":" + ban_record_json(record) + "}");
}

} // namespace dc24h::api::accounts_detail
