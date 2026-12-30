#include "dc24h/database/database.hpp"
#include "dc24h/security/secret_file.hpp"

#include <algorithm>
#include <new>
#include <stdexcept>
#ifndef _WIN32
#include <sys/un.h>
#endif

namespace dc24h::database {
Timeouts effective_timeouts(const Options& options) noexcept {
    return {options.connect_timeout ? options.connect_timeout : options.timeout,
        options.read_timeout ? options.read_timeout : options.timeout,
        options.write_timeout ? options.write_timeout : options.timeout};
}
namespace {
#ifdef _WIN32
constexpr std::size_t unix_socket_limit = 4096;
#else
constexpr std::size_t unix_socket_limit = sizeof(sockaddr_un::sun_path) - 1;
#endif

const char* diagnostic(ErrorKind kind) noexcept {
    switch (kind) {
    case ErrorKind::initialization: return "Database initialization failed";
    case ErrorKind::credentials: return "Cannot read private database password file";
    case ErrorKind::connection: return "Database connection is unusable";
    case ErrorKind::statement: return "Database statement failed";
    case ErrorKind::constraint: return "Database constraint violation";
    case ErrorKind::conflict: return "Database transaction conflict";
    case ErrorKind::result_shape: return "Database result shape invalid";
    case ErrorKind::limit: return "Database operation limit exceeded";
    case ErrorKind::transaction: return "Invalid database transaction state";
    case ErrorKind::wrong_thread: return "Database connection used from a different thread";
    }
    return "Database statement failed";
}
bool clean(std::string_view value, std::size_t maximum) {
    return !value.empty() && value.size() <= maximum &&
        std::none_of(value.begin(), value.end(), [](unsigned char c) { return c < 32 || c == 127; });
}
bool identifier(std::string_view value) {
    return !value.empty() && value.size() <= 64 &&
        std::all_of(value.begin(), value.end(), [](unsigned char c) {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                   (c >= '0' && c <= '9') || c == '_';
        });
}
} // namespace

Error::Error(ErrorKind kind, Operation operation, unsigned int native_code, bool outcome_unknown)
    : std::runtime_error(diagnostic(kind)), kind_(kind), operation_(operation), native_code_(native_code), outcome_unknown_(outcome_unknown) {}

void validate(const QueryLimits& limits) {
    if (limits.rows > 1024 || limits.columns == 0 || limits.columns > 64 ||
        limits.cell_bytes > 65536 || limits.total_bytes > 4 * 1024 * 1024) {
        throw Error(ErrorKind::limit, Operation::fetch);
    }
}

void validate(const Options& options) {
    const bool has_host = !options.host.empty();
    const bool has_socket = !options.socket.empty();
    const bool endpoint_ok = (has_host != has_socket) && options.port >= 1 && options.port <= 65535 &&
        (has_host ? clean(options.host, 253) : clean(options.socket, unix_socket_limit));
    if (!identifier(options.name) || !clean(options.user, 128) ||
        options.timeout == 0 || options.timeout > 60 || options.connect_timeout > 60 ||
        options.read_timeout > 60 || options.write_timeout > 60 || !endpoint_ok ||
        (!options.password_file.empty() && !clean(options.password_file, 4096)) ||
        (options.enabled && options.password_file.empty())) {
        throw std::invalid_argument("Invalid database settings");
    }
}

std::string read_password(const std::string& filename) {
    try { return security::read_private_secret(filename); }
    catch (const std::bad_alloc&) { throw; }
    catch (const std::exception&) { throw std::runtime_error("Cannot read private database password file"); }
}

} // namespace dc24h::database
