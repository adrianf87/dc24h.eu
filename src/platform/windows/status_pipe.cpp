#include "hub.hpp"
#include "private_pipe.hpp"
#include "../../api/server/status.hpp"

#include <algorithm>
#include <openssl/crypto.h>

namespace dc24h::windows {
namespace {
using namespace private_pipe;
constexpr wchar_t endpoint[] = LR"(\\.\pipe\dc24h-status-v1)";
constexpr wchar_t gateway_endpoint[] = LR"(\\.\pipe\dc24h-gateway-status-v1)";
constexpr wchar_t remote_endpoint[] = LR"(\\.\pipe\dc24h-remote-status-v1)";
constexpr DWORD max_status_body = 24 * 1024;
constexpr DWORD max_users_body = 20 * 1024;
constexpr DWORD max_maxmind_body = 4 * 1024;
constexpr DWORD max_message = (std::max)({max_status_body, max_users_body, max_maxmind_body}) + digest_size;

enum class Scope { operator_, gateway, remote };

const wchar_t* endpoint_for(Scope scope) {
    switch (scope) {
    case Scope::operator_: return endpoint;
    case Scope::gateway: return gateway_endpoint;
    case Scope::remote: return remote_endpoint;
    }
    fail();
}

std::string_view selector(ApiOperation route) {
    switch (route) {
    case ApiOperation::status: return {};
    case ApiOperation::users: return "U";
    case ApiOperation::ready: return "R";
    case ApiOperation::reload_tls: return "T";
    case ApiOperation::maxmind_status: return "G";
    }
    fail();
}

ApiOperation read_route(std::string_view field) {
    for (const auto route : {ApiOperation::status, ApiOperation::users, ApiOperation::ready, ApiOperation::reload_tls, ApiOperation::maxmind_status}) {
        if (selector(route) == field) { return route; }
    }
    fail();
}

std::size_t body_limit(ApiOperation route) {
    switch (route) {
    case ApiOperation::status: return max_status_body;
    case ApiOperation::users: return max_users_body;
    case ApiOperation::maxmind_status: return max_maxmind_body;
    case ApiOperation::ready:
    case ApiOperation::reload_tls: return 64;
    }
    fail();
}

bool allowed(ApiOperation route, Scope scope) {
    switch (scope) {
    case Scope::operator_: return route != ApiOperation::maxmind_status;
    case Scope::gateway: return route != ApiOperation::reload_tls;
    case Scope::remote: return route == ApiOperation::status || route == ApiOperation::ready;
    }
    return false;
}

std::string_view request_domain(ApiOperation route, Scope scope) {
    if (scope == Scope::gateway) { return "gateway-status-request-v1"; }
    if (scope == Scope::remote) { return "remote-status-request-v1"; }
    return route == ApiOperation::status ? "status-request-v1" : "api-request-v2";
}

std::string_view response_domain(ApiOperation route, Scope scope) {
    if (scope == Scope::gateway) { return "gateway-status-response-v1"; }
    if (scope == Scope::remote) { return "remote-status-response-v1"; }
    return route == ApiOperation::status ? "status-response-v1" : "api-response-v2";
}

std::string payload(Status& status, ApiOperation route) {
    switch (route) {
    case ApiOperation::status: {
        std::shared_ptr<const api::Snapshot> sampled;
        {
            std::lock_guard lock(status.mutex);
            sampled = status.snapshot;
        }
        if (!sampled) { fail(); }
        auto view = *sampled;
        view.instance_id = status.instance_id;
        if (status.profile) {
            const auto saved = status.profile->get();
            view.user_capacity = saved->user_capacity;
            view.user_limit_revision = saved->user_limit_revision;
        }
        auto body = api::server_detail::status_json(view);
        body.pop_back(); // The named pipe response omits the HTTP serializer's LF.
        return body;
    }
    case ApiOperation::users: {
        users::PresenceDirectory directory;
        {
            std::lock_guard lock(status.mutex);
            directory = status.users;
        }
        auto body = api::users_json(directory, status.moderation_instance);
        body.pop_back(); // The shared HTTP serializer terminates the JSON with LF.
        return body;
    }
    case ApiOperation::ready: {
        std::lock_guard lock(status.mutex);
        return status.ready ? R"({"status":"ready"})" : R"({"error":"not_ready"})";
    }
    case ApiOperation::reload_tls:
        try {
            if (status.reload_tls && status.reload_tls()) { return R"({"status":"reloaded"})"; }
        } catch (const std::exception&) {
            // Invalid replacement files keep the active TLS context.
        }
        return R"({"error":"tls_reload_refused"})";
    case ApiOperation::maxmind_status:
        try {
            if (status.maxmind_status) {
                auto body = status.maxmind_status();
                if (!body.empty() && body.size() <= max_maxmind_body) { return body; }
            }
        } catch (const std::exception&) {}
        return R"({"error":"maxminddb_unavailable"})";
    }
    fail();
}
std::jthread serve_api(const std::string& path, Status& status, PipeTokenPrincipals caller, Scope scope) {
    auto pipe = create(endpoint_for(scope), max_message, caller);
    auto credential = std::make_unique<Token>(path, scope == Scope::operator_ ? nullptr : &caller);
    return std::jthread([&status, path, scope, caller = std::move(caller), pipe = std::move(pipe),
        token = std::move(credential)](std::stop_token stop) mutable {
        auto next_token_check = GetTickCount64() + token_reload_interval;
        while (!stop.stop_requested()) {
            try {
                Channel channel(pipe.get(), max_message, stop);
                channel.connect();
                const auto challenge = nonce();
                channel.write(challenge);
                const auto request = channel.read(2 * digest_size + 1);
                if (request.size() < 2 * digest_size || !trusted_client(pipe.get(), caller)) { fail(); }
                const auto route = read_route(std::string_view(request).substr(2 * digest_size));
                if (!allowed(route, scope)) { fail(); }
                const auto now = GetTickCount64();
                if (now >= next_token_check) {
                    next_token_check = now + token_reload_interval;
                    // Fail closed until a protected token file is available again.
                    token.reset();
                    token = std::make_unique<Token>(path, scope == Scope::operator_ ? nullptr : &caller);
                }
                if (!token) { fail(); }
                // Preserve the original status request and bind each new route to both MACs.
                auto session = challenge + request.substr(0, digest_size);
                session += selector(route);
                const auto proof = token->mac(request_domain(route, scope), session);
                if (CRYPTO_memcmp(proof.data(), request.data() + digest_size, digest_size) || stop.stop_requested()) { fail(); }
                const auto body = payload(status, route);
                if (body.empty() || body.size() > body_limit(route)) { fail(); }
                channel.write(token->mac(response_domain(route, scope), session, body) + body);
                (void)channel.read(2); // bounded acknowledgement before DisconnectNamedPipe
            } catch (const std::exception&) {
                // Refuse malformed requests without exposing details to the client.
            }
            DisconnectNamedPipe(pipe.get());
        }
    });
}

std::string read_api(const std::string& path, ApiOperation route, Scope scope, const PipeTokenPrincipals* principals) {
    if (!allowed(route, scope)) { fail(); }
    const Token token(path, principals);
    const auto pipe = private_pipe::open(endpoint_for(scope));
    Channel channel(pipe.get(), max_message);
    const auto challenge = channel.read(digest_size);
    if (challenge.size() != digest_size) { fail(); }
    const auto client = nonce();
    auto session = challenge + client;
    session += selector(route);
    auto request = client + token.mac(request_domain(route, scope), session);
    request += selector(route);
    channel.write(request);
    const auto response = channel.read(static_cast<DWORD>(digest_size + body_limit(route)));
    if (response.size() <= digest_size) { fail(); }
    const auto body = response.substr(digest_size);
    const auto proof = token.mac(response_domain(route, scope), session, body);
    if (CRYPTO_memcmp(proof.data(), response.data(), digest_size)) { fail(); }
    channel.write("ok");
    return body;
}
} // namespace

std::jthread start_api(const std::string& path, Status& status) {
    if (path.empty()) { return {}; }
    return serve_api(path, status, {current_sid(), {}}, Scope::operator_);
}

std::jthread start_gateway_monitoring(const std::string& path, Status& status) {
    if (path.empty()) { return {}; }
    const auto authority = service_sid();
    if (authority.empty() || authority != current_sid()) { fail(); }
    return serve_api(path, status, {authority, lookup_service_sid(L"NT SERVICE\\dc24h-webadmin")}, Scope::gateway);
}

std::jthread start_remote_monitoring(const std::string& path, Status& status) {
    if (path.empty()) { return {}; }
    const auto authority = service_sid();
    if (authority.empty() || authority != current_sid()) { fail(); }
    return serve_api(path, status, {authority, lookup_service_sid(L"NT SERVICE\\dc24h-remote")}, Scope::remote);
}

std::string call_api(const std::string& path, ApiOperation route) {
    return read_api(path, route, Scope::operator_, nullptr);
}

std::string call_gateway_api(const std::string& path, ApiOperation route) {
    const PipeTokenPrincipals principals{service_sid(), lookup_service_sid(L"NT SERVICE\\dc24h-webadmin")};
    if (principals.authority.empty()) { fail(); }
    return read_api(path, route, Scope::gateway, &principals);
}

std::string call_remote_api(const std::string& path, ApiOperation route) {
    const PipeTokenPrincipals principals{service_sid(), lookup_service_sid(L"NT SERVICE\\dc24h-remote")};
    if (principals.authority.empty()) { fail(); }
    return read_api(path, route, Scope::remote, &principals);
}

std::string read_status(const std::string& path) {
    return call_api(path, ApiOperation::status);
}
} // namespace dc24h::windows
