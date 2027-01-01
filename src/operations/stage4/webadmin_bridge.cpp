#include "webadmin_bridge.hpp"

#include "bridge_http.hpp"
#include "../private_files.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <cstdlib>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>

namespace dc24h::stage4 {
namespace {
namespace fs = std::filesystem;
using nlohmann::json;
using storage::FileDescriptor;
using namespace std::chrono_literals;

constexpr std::string_view form = "application/x-www-form-urlencoded";
constexpr std::string_view maxmind_route = "/api/v1/stage4/hub/maxminddb";
constexpr std::string_view automatic_route = "/api/v1/stage4/hub/maxminddb/automatic";
constexpr auto reload_route = "/api/v1/tls/reload";
constexpr auto no_service = R"({"error":"unavailable"})";
constexpr auto missing = R"({"error":"not_found"})";

struct Route {
    std::string_view method, external, internal;
    bool live = false;
};

constexpr std::array routes{
    Route{"POST", "/api/v1/admin/access", "/api/v1/admin/access"},
    Route{"POST", "/api/v1/stage4/admin", "/api/v1/stage4/admin"},
    Route{"POST", "/api/v1/stage4/tls/renewal", "/api/v1/stage4/tls/renewal"},
    Route{"GET", "/api/v1/management", "/api/v1/management"},
    Route{"GET", "/api/v1/status", "/api/v1/status"},
    Route{"GET", "/api/v1/stage4/identity-summary", "/api/v1/stage4/identity-summary"},
    Route{"GET", "/api/v1/stage4/hub/health", "/api/v1/health", true},
    Route{"GET", "/api/v1/stage4/hub/ready", "/api/v1/ready", true},
    Route{"GET", "/api/v1/stage4/hub/status", "/api/v1/status", true},
    Route{"GET", "/api/v1/stage4/hub/users", "/api/v1/users", true},
    Route{"POST", "/api/v1/stage4/hub/kick", "/api/v1/stage4/kick", true},
    Route{"POST", "/api/v1/stage4/hub/name", "/api/v1/stage4/hub/name", true},
    Route{"POST", "/api/v1/stage4/hub/profile", "/api/v1/stage4/hub/profile", true},
    Route{"POST", "/api/v1/stage4/hub/language", "/api/v1/stage4/hub/language", true},
    Route{"POST", "/api/v1/stage4/hub/share-limits", "/api/v1/stage4/hub/share-limits", true},
    Route{"POST", "/api/v1/stage4/hub/user-limits", "/api/v1/stage4/hub/user-limits", true},
    Route{"POST", "/api/v1/stage4/hublist", "/api/v1/stage4/hublist", true},
    Route{"POST", "/api/v1/stage4/hublist/status", "/api/v1/stage4/hublist/status", true},
    Route{"POST", "/api/v1/stage4/hublist/entry", "/api/v1/stage4/hublist/entry", true},
    Route{"POST", "/api/v1/stage4/hublist/limit", "/api/v1/stage4/hublist/limit", true}};

bool hex(std::string_view value, bool lowercase = false) {
    return std::ranges::all_of(value, [lowercase](const char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (!lowercase && c >= 'A' && c <= 'F');
    });
}

void inspect(const fs::path& path, struct stat& status) {
    if (::lstat(path.c_str(), &status) != 0) {
        throw std::system_error(errno, std::generic_category(), "Cannot inspect local bridge endpoint");
    }
}

std::size_t content_length(const http::Request& request) {
    const auto value = request.header("content-length");
    if (value.empty() && !request.headers.contains("content-length")) {
        return 0;
    }
    std::size_t length = 0;
    const auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), length);
    if (error != std::errc{} || end != value.data() + value.size() || (value.size() > 1 && value.front() == '0')) {
        throw maxmind::Error(400, "bad_request");
    }
    return length;
}

std::string form_decode(std::string_view text) {
    std::string decoded;
    for (std::size_t i = 0; i < text.size(); ++i) {
        const auto ch = static_cast<unsigned char>(text[i]);
        if (ch > 127) {
            throw maxmind::Error(400, "invalid_maxminddb_settings");
        }
        if (ch == '%') {
            unsigned byte = 0;
            if (i + 2 >= text.size()) {
                throw maxmind::Error(400, "invalid_maxminddb_settings");
            }
            const auto [end, code] = std::from_chars(text.data() + i + 1, text.data() + i + 3, byte, 16);
            if (code != std::errc{} || end != text.data() + i + 3) {
                throw maxmind::Error(400, "invalid_maxminddb_settings");
            }
            decoded += static_cast<char>(byte);
            i += 2;
        } else {
            decoded += ch == '+' ? ' ' : static_cast<char>(ch);
        }
    }
    return decoded;
}

maxmind::Fields parse_fields(std::string_view body) {
    maxmind::Fields result;
    for (;;) {
        const auto amp = body.find('&');
        const auto field = body.substr(0, amp);
        const auto part = field.find('=');
        if (part == field.npos || result.size() == 3 ||
            !result.emplace(form_decode(field.substr(0, part)), form_decode(field.substr(part + 1))).second) {
            throw maxmind::Error(400, "invalid_maxminddb_settings");
        }
        if (amp == body.npos) {
            return result;
        }
        body.remove_prefix(amp + 1);
    }
}

void authorize_maxmind(const Endpoint& authority, const std::string& token, std::string_view digest, bool mutation) {
    const auto body = std::string("operation=maxminddb.") + (mutation ? "install" : "status") + "&session_digest=" +
        std::string(digest);
    const auto response = http::upstream(authority.socket, "POST", "/api/v1/stage4/admin", token, {}, body, 4s, 128);
    if (response.status == 401 || response.status == 403) {
        throw maxmind::Error(response.status, response.status == 401 ? "unauthorized" : "forbidden");
    }
    if (response.status != 200 || json::parse(response.body) != json{{"authorized", true}}) {
        throw maxmind::Error(503, "maxminddb_unavailable");
    }
}

http::Response maxmind_response(const http::Request& request, http::Input& input, maxmind::Databases& databases,
                                const Endpoint& authority, const std::string& token, std::size_t& upload_remaining) {
    try {
        const bool mutation = request.method == "POST";
        const bool automatic = request.target == automatic_route;
        if (automatic && !mutation) {
            return {404, missing};
        }
        const auto digest = request.header("x-dc24h-stage4-session-digest");
        if (digest.size() != 64 || !hex(digest, true)) {
            throw maxmind::Error(400, "bad_request");
        }
        const auto length = content_length(request);
        if (automatic) {
            if (request.header("content-type") != form || !length || length > 512) {
                throw maxmind::Error(400, "invalid_maxminddb_settings");
            }
        } else if (mutation) {
            upload_remaining = length;
            if (request.header("content-type") != "application/octet-stream" || length <= maxmind::frame_header_bytes) {
                throw maxmind::Error(400, "invalid_archives");
            }
            if (length > maxmind::upload_bytes) {
                throw maxmind::Error(413, "upload_too_large");
            }
        } else if (length != 0) {
            throw maxmind::Error(400, "bad_request");
        }
        const auto settings_body = automatic ? input.body(length) : std::string{};
        const auto authorize = [&] { authorize_maxmind(authority, token, digest, mutation); };
        authorize();
        json result;
        if (automatic) {
            result = databases.configure(parse_fields(settings_body));
        } else if (mutation) {
            const auto deadline = http::Clock::now() + maxmind::upload_timeout;
            result = databases.install([&](std::span<char> buffer) {
                const auto received = input.read(buffer, deadline);
                upload_remaining -= received;
                return received;
            }, length, authorize);
        } else {
            result = databases.status();
        }
        return {200, result.dump()};
    } catch (const maxmind::Error& error) {
        return {error.status, json{{"error", error.what()}}.dump()};
    } catch (const std::exception&) {
        return {503, R"({"error":"maxminddb_unavailable"})"};
    }
}

http::Response forward(const http::Request& request, http::Input& input, const BridgePaths& paths,
                       const std::string& authority_token) {
    const auto route = std::ranges::find_if(routes, [&](const auto& entry) {
        return entry.method == request.method && entry.external == request.target;
    });
    if (route == routes.end()) {
        return {404, missing};
    }
    std::size_t length = 0;
    try {
        length = content_length(request);
    } catch (const maxmind::Error&) {
        return {400, no_service};
    }
    if (request.method == "POST" ? (!length || length > 16384 || request.header("content-type") != form) : length != 0) {
        return {400, no_service};
    }
    http::Headers grants;
    for (const auto& [key, name] : std::array{
            std::pair{"x-dc24h-admin-grant", "X-DC24H-Admin-Grant"}, std::pair{"x-dc24h-session", "X-DC24H-Session"},
            std::pair{"x-dc24h-csrf", "X-DC24H-Csrf"}}) {
        if (request.headers.contains(key)) {
            const auto value = request.header(key);
            if (route->live || value.size() < 32 || value.size() > 128 || !hex(value)) {
                return {400, no_service};
            }
            grants.emplace(name, value);
        }
    }
    std::string token;
    try {
        token = route->live ? checked_hub_credentials(paths.live, ::geteuid()) : authority_token;
    } catch (const std::exception&) {
        return {503, no_service};
    }
    std::string body;
    try {
        body = input.body(length);
    } catch (const std::exception&) {
        return {400, no_service};
    }
    try {
        const auto timeout = request.target == "/api/v1/stage4/tls/renewal" ? 21s : 4s;
        auto response = http::upstream(route->live ? paths.live.socket : paths.authority.socket, request.method,
                                       route->internal, token, grants, body, timeout, 65536);
        constexpr std::array allowed{200U, 400U, 401U, 403U, 404U, 405U, 409U, 429U, 503U};
        if (std::ranges::find(allowed, response.status) != allowed.end()) {
            return response;
        }
    } catch (const std::exception&) {}
    return {502, no_service};
}

bool allowed_peer(int socket, uid_t uid) {
    ucred credentials{};
    socklen_t size = sizeof(credentials);
    return uid != 0 && ::getsockopt(socket, SOL_SOCKET, SO_PEERCRED, &credentials, &size) == 0 &&
        size == sizeof(credentials) && credentials.uid == uid;
}
} // namespace

BridgePaths installed_bridge_paths() {
    const auto* home = std::getenv("DC24H_HUB_HOME");
    const auto custom = home && *home;
    return {"/run/dc24h-stage4-bridge/bridge.sock",
        {"/run/dc24h-stage4-auth/api.sock", custom ? fs::path(home) / "webadmin/auth/api.token" :
            fs::path("/var/lib/dc24h-stage4-auth/api.token")},
        {"/run/dc24h-stage3-api/hub.sock", custom ? fs::path(home) / "hub/state/api.token" :
            fs::path("/var/lib/dc24h-stage3/api.token")}};
}

std::string checked_hub_credentials(const Endpoint& endpoint, uid_t uid) {
    struct stat parent{}, socket{};
    inspect(endpoint.socket.parent_path(), parent);
    inspect(endpoint.socket, socket);
    if (!S_ISDIR(parent.st_mode) || parent.st_uid != uid || (parent.st_mode & 0077) ||
        !S_ISSOCK(socket.st_mode) || socket.st_uid != uid || (socket.st_mode & 0077)) {
        throw std::runtime_error("Unsafe private C++ socket");
    }
    auto token = operations::read_checked(endpoint.token, 65, uid, 0077);
    if (token.ends_with('\n')) {
        token.pop_back();
    }
    if (token.size() != 64 || !hex(token)) {
        throw std::runtime_error("Invalid private C++ token");
    }
    return token;
}

json serving_tls(std::string_view method, const Endpoint& endpoint) {
    const auto response = http::upstream(endpoint.socket, method, reload_route,
        checked_hub_credentials(endpoint, ::geteuid()), {}, {}, 2s, 4096);
    if (response.status != 200) {
        throw std::runtime_error("TLS reload unavailable");
    }
    return json::parse(response.body);
}

BridgeServer::BridgeServer(BridgePaths paths, uid_t webadmin_uid, std::string authority_token)
    : paths_(std::move(paths)), webadmin_uid_(webadmin_uid), authority_token_(std::move(authority_token)),
      databases_(paths_.live.token.parent_path() / "maxminddb"),
      listener_(::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0)) {
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    const auto& path = paths_.socket.native();
    if (!listener_ || path.size() >= sizeof(address.sun_path)) {
        throw std::runtime_error("Cannot initialize the Stage IV bridge socket");
    }
    std::copy(path.begin(), path.end(), address.sun_path);
    if (::bind(listener_.get(), reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
        throw std::runtime_error("Cannot bind Stage IV bridge socket");
    }
    if (::chmod(paths_.socket.c_str(), 0660) != 0 || ::listen(listener_.get(), 8) != 0) {
        (void)::unlink(paths_.socket.c_str());
        throw std::runtime_error("Cannot publish Stage IV bridge socket");
    }
}

BridgeServer::~BridgeServer() { (void)::unlink(paths_.socket.c_str()); }

void BridgeServer::run(std::stop_token stop, bool automatic_updates) {
    struct Slot {
        std::atomic<bool> busy{false};
        std::jthread worker;
    };
    std::array<Slot, 8> slots{};
    std::jthread updater;
    if (automatic_updates) {
        updater = std::jthread([&](std::stop_token shutdown) { databases_.run(shutdown); });
    }
    while (!stop.stop_requested()) {
        pollfd ready{listener_.get(), POLLIN, 0};
        const auto received = ::poll(&ready, 1, 200);
        if (received == 0 || (received < 0 && errno == EINTR)) {
            continue;
        }
        if (received < 0 || !(ready.revents & POLLIN)) {
            throw std::runtime_error("Stage IV bridge listener failed");
        }
        FileDescriptor socket(::accept4(listener_.get(), nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK));
        if (!socket || !allowed_peer(socket.get(), webadmin_uid_)) {
            continue;
        }
        const auto available = std::ranges::find_if(slots, [](auto& slot) { return !slot.busy.load(); });
        if (available != slots.end()) {
            auto& slot = *available;
            slot.busy = true;
            slot.worker = std::jthread([this, &slot, peer = std::move(socket)] {
                serve(peer.get());
                slot.busy = false;
            });
        }
    }
}

void BridgeServer::serve(int socket) {
    http::Input input(socket);
    http::Response response{400, no_service};
    std::size_t upload_remaining = 0;
    try {
        const auto request = input.request();
        if (request.method != "GET" && request.method != "POST") {
            response = {501, no_service};
        } else if (request.target == maxmind_route || request.target == automatic_route) {
            response = maxmind_response(request, input, databases_, paths_.authority, authority_token_, upload_remaining);
        } else {
            response = forward(request, input, paths_, authority_token_);
        }
    } catch (const std::exception&) {}
    try {
        http::reply(socket, response.status, response.body);
        if (upload_remaining != 0 && response.status >= 400 && ::shutdown(socket, SHUT_WR) == 0) {
            // Let the gateway read an early refusal before closing with unread upload bytes.
            pollfd peer{socket, POLLRDHUP, 0};
            (void)::poll(&peer, 1, 1000);
        }
    } catch (const std::exception&) {}
}

} // namespace dc24h::stage4
