#include "internal.hpp"

namespace dc24h::api::accounts_detail {
using namespace accounts;

namespace {
std::string configuration_review_json(const configuration::ReviewSnapshot& snapshot, Role role) {
    auto fields = [&](const configuration::ReviewOptions& options) {
        std::string result = "{";
        for (const auto& option : options) {
            if (result.size() > 1) { result += ','; }
            result += json_string(option.key) + ':' + json_string(option.value);
        }
        return result + '}';
    };
    return "{\"schema\":2,\"maintenance\":true,\"read_only\":true,\"restart_required\":true,"
        "\"active_scope\":\"maintenance_process\",\"hub_active_available\":false,\"revision\":" +
        json_string(snapshot.revision) + ",\"matches_active\":" + (snapshot.matches_active ? "true" : "false") +
        ",\"can_disable_idle_timeout\":" + (role == Role::owner ? "true" : "false") +
        ",\"saved\":" + fields(snapshot.saved) + ",\"active\":" + fields(snapshot.active) + '}';
}
std::string_view configuration_revision(const Fields& fields) {
    const auto revision = fields.get("revision");
    if (revision.size() != 64 || revision.find_first_not_of("0123456789abcdef") != std::string_view::npos) { bad(); }
    return revision;
}
std::vector<std::pair<std::string,std::string>> configuration_changes(const Fields& fields) {
    if (fields.values.size() < 2 || fields.values.size() > 5) { bad(); }
    std::vector<std::pair<std::string,std::string>> changes;
    for (const auto& [key,value] : fields.values) {
        if (key == "revision") { continue; }
        if (key != "network_max_connections" && key != "network_idle_timeout" &&
            key != "logging_level" && key != "general_language") { bad(); }
        changes.emplace_back(key,value);
    }
    return changes;
}
} // namespace

std::string configuration_review_request(const Request& request, const configuration::Review& review, Role role) {
    if (request.method == "GET") {
        return response(200, configuration_review_json(review.read(), role));
    }
    if (request.method != "POST") { return response(405, "{\"error\":\"method_not_allowed\"}", false, "GET, POST"); }
    Fields fields;
    form(request.body, fields);
    const auto revision = configuration_revision(fields);
    const bool valid = review.validate_candidate(revision, configuration_changes(fields));
    return response(200, valid ? "{\"valid\":true,\"written\":false,\"restart_required\":true}" :
        "{\"valid\":false,\"written\":false,\"restart_required\":true}");
}
std::string configuration_write_request(const Request& request, const configuration::Review& review,
    const database::Options& database_options, std::uint64_t actor, Role role, bool& written) {
    if (request.method != "POST") { throw HttpError{405,"method_not_allowed"}; }
    const bool restoring = request.target == "/api/v1/management/configuration/restore";
    Fields fields;form(request.body, fields);
    const auto revision = configuration_revision(fields);
    const auto confirmation = fields.values.extract("confirm_idle_off");
    if (!confirmation.empty() && confirmation.mapped() != "1") { bad(); }
    using configuration::IdleDisableAuthorization;
    auto idle_disable = IdleDisableAuthorization::forbidden;
    if (role == Role::owner) {
        idle_disable = confirmation.empty() ? IdleDisableAuthorization::confirmation_required : IdleDisableAuthorization::confirmed;
    }
    std::vector<std::pair<std::string,std::string>> changes;
    if (restoring) { fields.exact({"revision"}); }
    else {
        changes = configuration_changes(fields);
        if (!review.validate_candidate(revision,changes)) { throw HttpError{422,"invalid_configuration"}; }
    }
    database::Connection connection(database_options);
    audit::Repository audit(connection);
    const auto timestamp = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    const auto entry = audit.begin_configuration(restoring ? "configuration.restore" : "configuration.write", actor,timestamp);
    std::string new_revision;
    try {
        new_revision = restoring ? review.restore_backup(revision,idle_disable) : review.write_candidate(revision,changes,idle_disable);
    } catch (const configuration::WriteOutcomeUnknown&) {
        // Durable 'started' audit entry tells operators that recovery may be needed.
        throw;
    } catch (...) {
        try { audit.finish_configuration(entry,actor,false); }
        catch (...) { throw configuration::WriteOutcomeUnknown(); }
        throw;
    }
    written = true; // A later audit failure must never imply that the INI stayed unchanged.
    try { audit.finish_configuration(entry,actor,true); }
    catch (...) { throw configuration::WriteOutcomeUnknown(); }
    return response(200,"{\"written\":true,\"restart_required\":true,\"revision\":"+
        json_string(new_revision)+",\"backup_available\":true}");
}

} // namespace dc24h::api::accounts_detail
