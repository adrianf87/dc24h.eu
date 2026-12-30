#include "stage4_pipe.hpp"
#include "private_pipe.hpp"
#include "stage4_live_routes.hpp"
#include "dc24h/api/http.hpp"

#include <openssl/crypto.h>
#include <cstdlib>
#include <filesystem>
#include <utility>

namespace dc24h::windows {
namespace {
using namespace private_pipe;
constexpr DWORD max_response_body = 64 * 1024;
constexpr DWORD max_response_header = 1024;
constexpr DWORD max_message = max_response_body + max_response_header + digest_size;
constexpr DWORD response_timeout = 15000;
constexpr DWORD account_response_timeout = 21000;

enum class Scope { account, live, remote, local, host, adc_maintenance, maintenance_audit };
struct Protocol {
    const wchar_t* endpoint;
    Scope scope;
    std::string_view client_proof, server_proof, request_proof, response_proof;
};

constexpr Protocol account_protocol{LR"(\\.\pipe\dc24h-stage4-account-v1)", Scope::account,
    "stage4-client-v1", "stage4-server-v1", "stage4-request-v1", "stage4-response-v1"};
constexpr Protocol live_protocol{LR"(\\.\pipe\dc24h-stage4-live-v1)", Scope::live,
    "stage4-live-client-v1", "stage4-live-server-v1", "stage4-live-request-v1", "stage4-live-response-v1"};
constexpr Protocol remote_protocol{LR"(\\.\pipe\dc24h-remote-account-v1)", Scope::remote,
    "remote-account-client-v1", "remote-account-server-v1", "remote-account-request-v1", "remote-account-response-v1"};
constexpr Protocol local_protocol{LR"(\\.\pipe\dc24h-local-account-v1)", Scope::local,
    "local-account-client-v1", "local-account-server-v1", "local-account-request-v1", "local-account-response-v1"};
constexpr Protocol host_protocol{LR"(\\.\pipe\dc24h-stage4-adc-owner-v1)", Scope::host,
    "stage4-adc-owner-client-v1", "stage4-adc-owner-server-v1", "stage4-adc-owner-request-v1", "stage4-adc-owner-response-v1"};
constexpr Protocol adc_maintenance_protocol{LR"(\\.\pipe\dc24h-stage4-adc-maintenance-v1)", Scope::adc_maintenance,
    "stage4-adc-maintenance-client-v1", "stage4-adc-maintenance-server-v1",
    "stage4-adc-maintenance-request-v1", "stage4-adc-maintenance-response-v1"};
constexpr std::string_view adc_maintenance_route = "/api/v1/internal/adc-maintenance";
constexpr Protocol maintenance_audit_protocol{LR"(\\.\pipe\dc24h-stage4-maintenance-audit-v1)", Scope::maintenance_audit,
    "stage4-maintenance-audit-client-v1", "stage4-maintenance-audit-server-v1",
    "stage4-maintenance-audit-request-v1", "stage4-maintenance-audit-response-v1"};
constexpr std::string_view maintenance_audit_route = "/api/v1/internal/maintenance-audit";

std::filesystem::path adc_maintenance_token() {
    const auto* path = _wgetenv(L"ProgramData");
    if (!path || !*path) { fail(); }
    return std::filesystem::path(path) / L"dc24h-stage4-shared" / L"adc-maintenance.token";
}

PipeTokenPrincipals adc_maintenance_principals() {
    return {L"S-1-5-18", lookup_service_sid(L"NT SERVICE\\dc24h-stage4")};
}

bool allowed(const api::Request& request, Scope scope) {
    const bool read = request.method == "GET";
    const bool write = request.method == "POST";
    const bool access = write && request.target == "/api/v1/admin/access";
    switch (scope) {
    case Scope::account:
        return access || (read && request.target == "/api/v1/stage4/identity-summary") ||
            (write && (request.target == api::stage4_admin_path || stage4_live_route(request.target)));
    case Scope::live:
        return write && stage4_live_route(request.target);
    case Scope::remote:
        return access || (read && request.target == "/api/v1/management");
    case Scope::local:
        return (read || write) && (request.target == "/api/v1/admin/access" || request.target == "/api/v1/admin" ||
            request.target == "/api/v1/audit" || request.target.starts_with("/api/v1/accounts") ||
            request.target.starts_with("/api/v1/bans") || request.target.starts_with("/api/v1/management"));
    case Scope::host:
        return write && request.target == "/api/v1/internal/webadmin";
    case Scope::adc_maintenance:
        return false;
    case Scope::maintenance_audit:
        return write && request.target == maintenance_audit_route;
    }
    return false;
}

std::string dispatch(std::string_view wire, Scope scope, api::AccountHandler& account, security::TokenBucket& requests) {
    api::Request request;
    if (scope == Scope::adc_maintenance) {
        if (wire.size() > 4000) { return api::response(400, R"({"error":"bad_request"})"); }
        if (!requests.admit(security::Clock::now())) { return api::response(429, R"({"error":"rate_limited"})"); }
        request.method = "POST";
        request.target = adc_maintenance_route;
        request.body = wire;
        return account(request);
    }
    api::RequestParser parser;
    if (parser.parse(wire, request, {.all_paths = true}) != api::ParseState::complete || !request.authorization.empty() ||
        (scope != Scope::remote && scope != Scope::local && (!request.admin_grant.empty() || !request.admin_session.empty() ||
                                   !request.admin_csrf.empty()))) {
        return api::response(400, R"({"error":"bad_request"})");
    }
    if (!requests.admit(security::Clock::now())) { return api::response(429, R"({"error":"rate_limited"})"); }
    if (request.method == "GET" && request.target == "/api/v1/status" && request.body.empty()) {
        if (scope == Scope::local) { return api::response(200, R"({"status":"ok"})"); }
        if (scope == Scope::account || scope == Scope::remote) {
            return api::response(200, R"({"status":"ok","source":"stage4-account-service"})");
        }
    }
    if (allowed(request, scope)) { return account(request); }
    return api::response(404, R"({"error":"not_found"})");
}

bool matches(const std::string& proof, std::string_view supplied) {
    return supplied.size() == digest_size && CRYPTO_memcmp(proof.data(), supplied.data(), digest_size) == 0;
}
std::jthread start(const Protocol& protocol, const std::string& path, PipeTokenPrincipals principals, api::AccountHandler account) {
    auto peer = principals;
    if (protocol.scope == Scope::maintenance_audit) { std::swap(peer.authority, peer.gateway); }
    const bool exact_peer = protocol.scope == Scope::adc_maintenance || protocol.scope == Scope::local ||
        protocol.scope == Scope::maintenance_audit;
    auto pipe = private_pipe::create(protocol.endpoint, max_message, peer);
    auto token = std::make_unique<Token>(path, &principals);
    return std::jthread([protocol, path, principals = std::move(principals), pipe = std::move(pipe), token = std::move(token),
                         account = std::move(account), peer = std::move(peer), exact_peer](std::stop_token stop) mutable {
        security::TokenBucket requests{{16, 32}};
        auto next_token_check = GetTickCount64() + token_reload_interval;
        while (!stop.stop_requested()) {
            try {
                Channel channel(pipe.get(), max_message, stop);
                channel.connect();
                const auto challenge = nonce();
                channel.write(challenge);
                const auto greeting = channel.read(2 * digest_size);
                if (greeting.size() != 2 * digest_size ||
                    !trusted_client(pipe.get(), peer, exact_peer)) { fail(); }
                const auto now = GetTickCount64();
                if (now >= next_token_check) {
                    next_token_check = now + token_reload_interval;
                    token.reset();
                    token = std::make_unique<Token>(path, &principals);
                }
                const auto session = challenge + greeting.substr(0, digest_size);
                if (!token || !matches(token->mac(protocol.client_proof, session), std::string_view(greeting).substr(digest_size))) { fail(); }
                channel.write(token->mac(protocol.server_proof, session));

                const auto request_limit = protocol.scope == Scope::account ? api::max_request_bytes : api::max_header_bytes;
                auto signed_request = channel.read(digest_size + static_cast<DWORD>(request_limit));
                Erase erase_request{signed_request};
                if (signed_request.size() <= digest_size) { fail(); }
                const auto wire = std::string_view(signed_request).substr(digest_size);
                if (!matches(token->mac(protocol.request_proof, session, wire), std::string_view(signed_request).substr(0, digest_size)) ||
                    stop.stop_requested()) { fail(); }
                auto response = dispatch(wire, protocol.scope, account, requests);
                Erase erase_response{response};
                const auto header_end = response.find("\r\n\r\n");
                if (header_end == response.npos || header_end + 4 > max_response_header ||
                    response.size() - header_end - 4 > max_response_body) {
                    OPENSSL_cleanse(response.data(), response.size());
                    response = api::response(503, R"({"error":"outcome_unknown"})");
                }
                auto signed_response = token->mac(protocol.response_proof, session, response);
                Erase erase_signed_response{signed_response};
                signed_response += response;
                channel.write(signed_response);
                (void)channel.read(2); // Let the client finish reading before disconnecting.
            } catch (const std::exception&) {
                // Pipe errors or unauthorized requests disclose no request or response data.
            }
            DisconnectNamedPipe(pipe.get());
        }
    });
}

std::string call(const Protocol& protocol, const std::string& path,
                 const PipeTokenPrincipals& principals, std::string_view request) {
    const auto request_limit = protocol.scope == Scope::account ? api::max_request_bytes : api::max_header_bytes;
    if (request.empty() || request.size() > request_limit) { fail(); }
    if (request.size() > api::max_header_bytes) {
        const auto parsed = api::parse_request(request, true);
        if (parsed.state != api::ParseState::complete || parsed.request.method != "POST" ||
            parsed.request.target != api::stage4_admin_path) { fail(); }
    }
    const Token token(path, &principals);
    const auto pipe = private_pipe::open(protocol.endpoint);
    Channel channel(pipe.get(), max_message);
    const auto challenge = channel.read(digest_size);
    if (challenge.size() != digest_size) { fail(); }
    const auto client = nonce();
    const auto session = challenge + client;
    channel.write(client + token.mac(protocol.client_proof, session));
    // The request can carry credentials, so confirm the worker holds the
    // protected token before forwarding the request to the pipe.
    if (!matches(token.mac(protocol.server_proof, session), channel.read(digest_size))) { fail(); }
    auto signed_request = token.mac(protocol.request_proof, session, request);
    Erase erase_request{signed_request};
    signed_request.append(request);
    channel.write(signed_request);
    const auto timeout = protocol.scope == Scope::local ? 40'000 :
        protocol.scope == Scope::account ? account_response_timeout : response_timeout;
    auto response = channel.read(max_message, timeout);
    Erase erase_response{response};
    if (response.size() <= digest_size) { fail(); }
    const auto body = std::string_view(response).substr(digest_size);
    if (!matches(token.mac(protocol.response_proof, session, body), std::string_view(response).substr(0, digest_size))) { fail(); }
    channel.write("ok");
    return std::string(body);
}
} // namespace

std::jthread start_stage4_api(const std::string& path, PipeTokenPrincipals principals, api::AccountHandler account) {
    return start(account_protocol, path, std::move(principals), std::move(account));
}

std::string stage4_api_request(const std::string& path, const PipeTokenPrincipals& principals, std::string_view request) {
    return call(account_protocol, path, principals, request);
}

std::jthread start_stage4_live_api(const std::string& path, PipeTokenPrincipals principals, api::AccountHandler handler) {
    return start(live_protocol, path, std::move(principals), std::move(handler));
}

std::string stage4_live_api_request(const std::string& path, const PipeTokenPrincipals& principals, std::string_view request) {
    return call(live_protocol, path, principals, request);
}

std::jthread start_stage4_remote_api(const std::string& path, PipeTokenPrincipals principals, api::AccountHandler handler) {
    return start(remote_protocol, path, std::move(principals), std::move(handler));
}

std::string stage4_remote_api_request(const std::string& path, const PipeTokenPrincipals& principals, std::string_view request) {
    return call(remote_protocol, path, principals, request);
}

std::jthread start_local_api(const std::string& path, const std::wstring& sid, api::AccountHandler handler) {
    return start(local_protocol, path, {sid, {}}, std::move(handler));
}

std::string local_api_request(const std::string& path, const std::wstring& sid, std::string_view request) {
    return call(local_protocol, path, {sid, {}}, request);
}

std::jthread start_stage4_host_api(const std::string& path, PipeTokenPrincipals principals, api::AccountHandler handler) {
    return start(host_protocol, path, std::move(principals), std::move(handler));
}

std::string stage4_host_api_request(const std::string& path, const PipeTokenPrincipals& principals, std::string_view request) {
    return call(host_protocol, path, principals, request);
}

std::jthread start_stage4_adc_maintenance_api(api::AccountHandler handler) {
    const auto token = adc_maintenance_token();
    if (!std::filesystem::exists(token)) { return {}; }
    return start(adc_maintenance_protocol, utf8(token.native()), adc_maintenance_principals(), std::move(handler));
}

std::string stage4_adc_maintenance_request(std::string_view body) {
    const auto principals = adc_maintenance_principals();
    if (current_sid() != principals.gateway || body.empty() || body.size() > 4000) { fail(); }
    return call(adc_maintenance_protocol, utf8(adc_maintenance_token().native()), principals, body);
}

std::jthread start_stage4_maintenance_audit_api(const std::string& path, PipeTokenPrincipals account, api::AccountHandler handler) {
    return start(maintenance_audit_protocol, path, std::move(account), std::move(handler));
}

std::string stage4_maintenance_audit_request(const std::string& path, const PipeTokenPrincipals& account, std::string_view fields) {
    if (current_sid() != L"S-1-5-18" || fields.empty() || fields.size() > 512) { fail(); }
    auto wire = "POST " + std::string(maintenance_audit_route) + " HTTP/1.1\r\nHost: localhost\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: " + std::to_string(fields.size()) +
        "\r\nConnection: close\r\n\r\n";
    Erase erase{wire};
    wire.append(fields);
    return call(maintenance_audit_protocol, path, account, wire);
}

} // namespace dc24h::windows
