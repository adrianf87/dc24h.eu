#include "internal.hpp"

namespace dc24h::api::webadmin_detail {

bool host_setting(std::string_view key) {
    return key == certificate_settings[0] || key == certificate_settings[1] || key == tls_renewal_setting ||
        key == session_idle_setting;
}

namespace {
struct Erase {
    std::string& value;
    ~Erase() { OPENSSL_cleanse(value.data(), value.size()); }
};
} // namespace

// The peer is the local account service. It authenticates the hub PID and the
// existing private API bearer, then uses its own restricted host controllers.
std::string request_host_settings(const Options& account_api, accounts::AccountId actor,
    std::string_view key, std::optional<std::string_view> value, std::stop_token stop) {
    if (!account_api.enabled || stop.stop_requested()) { return {}; }
    sockaddr_un address{};
    if (!account_api.socket_path.starts_with('/') || account_api.socket_path.size() >= sizeof(address.sun_path)) { return {}; }
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, account_api.socket_path.c_str(), account_api.socket_path.size() + 1);
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) { return {}; }
    struct Close { int fd; ~Close() { (void)::close(fd); } } close{fd};
    if (::connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) { return {}; }
    struct ucred peer{};
    socklen_t size = sizeof(peer);
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &size) != 0 || size != sizeof(peer) || peer.uid != ::geteuid()) {
        return {};
    }

    std::string token;
    try { token = security::read_private_secret(account_api.token_file); }
    catch (const std::runtime_error&) { return {}; }
    const Erase erase_token{token};
    if (!valid_token(token)) { return {}; }
    std::string body = value ? "operation=set" : "operation=get";
    body += "&actor_id=" + std::to_string(actor.value()) + "&key=" + std::string(key);
    if (value) {
        body += "&value=";
        constexpr std::string_view hex = "0123456789ABCDEF";
        for (const char character : *value) {
            const auto byte = static_cast<unsigned char>(character);
            body += '%';
            body += hex[byte >> 4];
            body += hex[byte & 15];
        }
    }
    std::string request;
    request.reserve(256 + body.size());
    const Erase erase_request{request};
    request.append("POST ").append(webadmin_host_path).append(" HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer ")
        .append(token).append("\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: ")
        .append(std::to_string(body.size())).append("\r\nConnection: close\r\n\r\n").append(body);
    const auto deadline = users::Clock::now() + std::chrono::seconds(24);
    const auto ready = [&](short events) {
        while (!stop.stop_requested() && users::Clock::now() < deadline) {
            pollfd watch{fd, events, 0};
            const auto result = ::poll(&watch, 1, 100);
            if (result > 0) { return (watch.revents & (events | POLLHUP)) != 0; }
            if (result < 0 && errno != EINTR) { break; }
        }
        return false;
    };
    for (auto remaining = std::string_view(request); !remaining.empty();) {
        if (!ready(POLLOUT)) { return {}; }
        const auto count = ::send(fd, remaining.data(), remaining.size(), MSG_NOSIGNAL);
        if (count < 0 && (errno == EAGAIN || errno == EINTR)) { continue; }
        if (count <= 0) { return {}; }
        remaining.remove_prefix(static_cast<std::size_t>(count));
    }
    std::string reply;
    while (reply.size() < 4096 && ready(POLLIN)) {
        char buffer[1024];
        const auto count = ::recv(fd, buffer, sizeof(buffer), 0);
        if (count == 0 && reply.find("\r\n\r\n") != std::string::npos) { return reply; }
        if (count < 0 && (errno == EAGAIN || errno == EINTR)) { continue; }
        if (count <= 0) { break; }
        reply.append(buffer, static_cast<std::size_t>(count));
    }
    if (value) { throw configuration::WriteOutcomeUnknown(); }
    return {};
}

// The internal response contains a bounded JSON array of ASCII key=value strings.
// The host service emits only fixed keys and validated certificate lineages.
std::string host_values(std::string_view reply) {
    constexpr std::string_view prefix = "{\"settings\":[";
    if (!reply.starts_with(prefix) || !reply.ends_with("]}")) { return {}; }
    reply.remove_prefix(prefix.size());
    reply.remove_suffix(2);
    std::string result;
    while (!reply.empty()) {
        if (!reply.starts_with('"')) { return {}; }
        const auto end = reply.find('"', 1);
        if (end == std::string_view::npos) { return {}; }
        const auto line = reply.substr(1, end - 1);
        const auto equal = line.find('=');
        if (equal == std::string_view::npos || !host_setting(line.substr(0, equal)) ||
            line.find_first_of("\\\r\n") != std::string_view::npos) { return {}; }
        append_line(result, line);
        reply.remove_prefix(end + 1);
        if (reply.empty()) { break; }
        if (!reply.starts_with(',') || reply.size() == 1) { return {}; }
        reply.remove_prefix(1);
    }
    return result;
}

} // namespace dc24h::api::webadmin_detail
