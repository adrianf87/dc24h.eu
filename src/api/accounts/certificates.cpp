#include "internal.hpp"

namespace dc24h::api::accounts_detail {
using namespace accounts;

namespace {
std::string root_control(std::string_view path, std::string_view message, long seconds,
    const char* unavailable, const char* failure, bool optional = false) {
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) { throw HttpError{503,unavailable}; }
    struct Close { int fd; ~Close() { (void)::close(fd); } } close{fd};
    const timeval timeout{seconds, 0};
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    if (path.size() >= sizeof(address.sun_path)) { throw HttpError{503,unavailable}; }
    std::memcpy(address.sun_path, path.data(), path.size());
    if (::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0 ||
        ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0) {
        throw HttpError{503,unavailable};
    }
    if (::connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
        if (optional && (errno == ENOENT || errno == EACCES)) { return {}; }
        throw HttpError{503,unavailable};
    }
    struct ucred peer{};
    socklen_t size = sizeof(peer);
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &size) != 0 || size != sizeof(peer) || peer.uid != 0) {
        throw HttpError{503,unavailable};
    }
    if (::send(fd, message.data(), message.size(), MSG_NOSIGNAL) != static_cast<ssize_t>(message.size()) ||
        ::shutdown(fd, SHUT_WR) != 0) {
        throw HttpError{503,failure};
    }
    std::string result;
    char buffer[4096];
    while (result.size() < sizeof(buffer)) {
        const auto count = ::recv(fd, buffer, sizeof(buffer) - result.size(), 0);
        if (count <= 0) { throw HttpError{503,failure}; }
        result.append(buffer, static_cast<std::size_t>(count));
        if (result.ends_with('\n')) { break; }
    }
    if (!result.starts_with('{') || !result.ends_with("}\n") ||
        result.find_first_of("\r\n\0", 0, 3) != result.size() - 1) {
        throw HttpError{503,failure};
    }
    return result;
}
} // namespace

std::string tls_controller(std::string_view operation, std::uint64_t actor) {
    const auto failure = operation == "enable" || operation == "disable" ? "outcome_unknown" : "tls_unavailable";
    const auto result = root_control("/run/dc24h-tls-control.sock", std::string(operation) + " " +
        std::to_string(actor) + "\n", 18, "tls_unavailable", failure);
    if (!result.starts_with("{\"schema\":1,\"configured\":")) { throw HttpError{503,failure}; }
    return result;
}

std::string stage4_tls_renewal(const Request& request, const database::Options& options) {
    if (request.method != "POST") { throw HttpError{405,"method_not_allowed"}; }
    Fields fields;
    form(request.body, fields);
    const auto operation = fields.get("operation");
    const bool mutation = operation == "enable" || operation == "disable";
    if (!mutation && operation != "status" && operation != "check") { bad(); }
    fields.exact({"operation","session_digest"});
    database::Connection connection(options);
    const auto actor = stage4_actor(connection, fields.get("session_digest"), stage4_now());
    if (mutation && actor.role != Role::owner) { throw HttpError{403,"forbidden"}; }
    return response(200, tls_controller(operation, actor.account.id));
}

std::string certificate_control(std::string_view message, bool mutation) {
    const auto failure = mutation ? "outcome_unknown" : "certificates_unavailable";
    auto result = root_control("/run/dc24h-service/certificates.sock", message, 3, "certificates_unavailable",
        failure, !mutation);
    if (result.empty()) { return "{\"hub\":null,\"webadmin\":null}"; }
    if (result == "{\"error\":\"invalid_certificate\"}\n") { throw HttpError{400,"invalid_certificate"}; }
    if (result == "{\"error\":\"invalid_input\"}\n") { bad(); }
    if (!result.starts_with("{\"hub\":")) { throw HttpError{503,failure}; }
    return result;
}

namespace {
constexpr std::string_view lineage_prefix = "/etc/letsencrypt/live/";
} // namespace

bool valid_lineage(std::string_view directory) {
    return directory.starts_with(lineage_prefix) && directory.size() > lineage_prefix.size() &&
        directory.size() <= lineage_prefix.size() + 255 && directory.substr(lineage_prefix.size()).find_first_not_of(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-") == std::string_view::npos;
}

void validate_certificate_selection(std::string_view target, std::string_view mode, std::string_view directory) {
    if (target != "hub" && target != "webadmin") { bad(); }
    if (mode == "letsencrypt") {
        if (!valid_lineage(directory)) { bad(); }
    } else if (mode != "custom" || !directory.empty()) { bad(); }
}

std::string select_certificate(database::Connection& connection, std::uint64_t actor, std::int64_t at,
    std::string_view target, std::string_view mode, std::string_view directory) {
    audit::Repository audit(connection);
    const auto event = audit.begin_configuration("configuration.write", actor, at / 1000);
    std::string result;
    try {
        result = certificate_control("select " + std::string(target) + " " + std::string(mode) + " " +
            std::string(directory) + "\n", true);
    } catch (const HttpError& error) {
        if (std::string_view(error.key) != "outcome_unknown") {
            audit.finish_configuration(event, actor, false);
        }
        throw;
    }
    try { audit.finish_configuration(event, actor, true); }
    catch (...) { throw HttpError{503,"outcome_unknown"}; }
    return result;
}

std::string stage4_certificate_selection(const Fields& fields, database::Connection& connection,
    const Stage4Actor& actor) {
    fields.exact({"operation","session_digest","target","mode","directory"});
    if (actor.role != Role::owner) { throw HttpError{403,"forbidden"}; }
    const auto target = fields.get("target");
    const auto mode = fields.get("mode");
    const auto directory = fields.get("directory");
    validate_certificate_selection(target, mode, directory);

    return response(200, select_certificate(connection, actor.account.id, stage4_now(), target, mode, directory));
}

} // namespace dc24h::api::accounts_detail
