#include "stage4_pipe.hpp"
#include "private_pipe.hpp"
#include "dc24h/api/http.hpp"

#include <openssl/crypto.h>
#include <utility>

namespace dc24h::windows {
namespace {
using namespace private_pipe;
constexpr wchar_t endpoint[] = LR"(\\.\pipe\dc24h-stage4-account-v1)";
constexpr DWORD max_response_body = 64 * 1024;
constexpr DWORD max_response_header = 1024;
constexpr DWORD max_message = max_response_body + max_response_header + digest_size;
constexpr DWORD response_timeout = 15000;

std::string dispatch(std::string_view wire, api::AccountHandler& account, security::TokenBucket& requests) {
    api::Request request;
    api::RequestParser parser;
    if (parser.parse(wire, request, {.all_paths = true}) != api::ParseState::complete || !request.authorization.empty() ||
        !request.admin_grant.empty() || !request.admin_session.empty() || !request.admin_csrf.empty()) {
        return api::response(400, R"({"error":"bad_request"})");
    }
    if (!requests.admit(security::Clock::now())) { return api::response(429, R"({"error":"rate_limited"})"); }
    if (request.method == "GET" && request.target == "/api/v1/status") {
        return api::response(200, R"({"status":"ok","source":"stage4-account-service"})");
    }
    if ((request.method == "GET" && request.target == "/api/v1/stage4/identity-summary") ||
        (request.method == "POST" && (request.target == "/api/v1/admin/access" || request.target == "/api/v1/stage4/admin"))) {
        return account(request);
    }
    return api::response(404, R"({"error":"not_found"})");
}

bool matches(const std::string& proof, std::string_view supplied) {
    return supplied.size() == digest_size && CRYPTO_memcmp(proof.data(), supplied.data(), digest_size) == 0;
}
} // namespace

std::jthread start_stage4_api(const std::string& path, PipeTokenPrincipals principals, api::AccountHandler account) {
    auto pipe = private_pipe::create(endpoint, max_message, principals);
    auto token = std::make_unique<Token>(path, &principals);
    return std::jthread([path, principals = std::move(principals), pipe = std::move(pipe), token = std::move(token),
                         account = std::move(account)](std::stop_token stop) mutable {
        security::TokenBucket requests{{16, 32}};
        auto next_token_check = GetTickCount64() + token_reload_interval;
        while (!stop.stop_requested()) {
            try {
                Channel channel(pipe.get(), max_message, stop);
                channel.connect();
                const auto challenge = nonce();
                channel.write(challenge);
                const auto greeting = channel.read(2 * digest_size);
                if (greeting.size() != 2 * digest_size || !trusted_client(pipe.get(), principals)) { fail(); }
                const auto now = GetTickCount64();
                if (now >= next_token_check) {
                    next_token_check = now + token_reload_interval;
                    token.reset();
                    token = std::make_unique<Token>(path, &principals);
                }
                const auto session = challenge + greeting.substr(0, digest_size);
                if (!token || !matches(token->mac("stage4-client-v1", session), std::string_view(greeting).substr(digest_size))) { fail(); }
                channel.write(token->mac("stage4-server-v1", session));

                auto signed_request = channel.read(digest_size + static_cast<DWORD>(api::max_request_bytes));
                Erase erase_request{signed_request};
                if (signed_request.size() <= digest_size) { fail(); }
                const auto wire = std::string_view(signed_request).substr(digest_size);
                if (!matches(token->mac("stage4-request-v1", session, wire), std::string_view(signed_request).substr(0, digest_size)) ||
                    stop.stop_requested()) { fail(); }
                auto response = dispatch(wire, account, requests);
                Erase erase_response{response};
                const auto header_end = response.find("\r\n\r\n");
                if (header_end == response.npos || header_end + 4 > max_response_header ||
                    response.size() - header_end - 4 > max_response_body) {
                    OPENSSL_cleanse(response.data(), response.size());
                    response = api::response(503, R"({"error":"outcome_unknown"})");
                }
                auto signed_response = token->mac("stage4-response-v1", session, response);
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

std::string stage4_api_request(const std::string& path, const PipeTokenPrincipals& principals, std::string_view request) {
    if (request.empty() || request.size() > api::max_request_bytes) { fail(); }
    const Token token(path, &principals);
    const auto pipe = private_pipe::open(endpoint);
    Channel channel(pipe.get(), max_message);
    const auto challenge = channel.read(digest_size);
    if (challenge.size() != digest_size) { fail(); }
    const auto client = nonce();
    const auto session = challenge + client;
    channel.write(client + token.mac("stage4-client-v1", session));
    // The request can carry credentials, so confirm the worker holds the
    // protected token before forwarding the request to the pipe.
    if (!matches(token.mac("stage4-server-v1", session), channel.read(digest_size))) { fail(); }
    auto signed_request = token.mac("stage4-request-v1", session, request);
    Erase erase_request{signed_request};
    signed_request.append(request);
    channel.write(signed_request);
    auto response = channel.read(max_message, response_timeout);
    Erase erase_response{response};
    if (response.size() <= digest_size) { fail(); }
    const auto body = std::string_view(response).substr(digest_size);
    if (!matches(token.mac("stage4-response-v1", session, body), std::string_view(response).substr(0, digest_size))) { fail(); }
    channel.write("ok");
    return std::string(body);
}

} // namespace dc24h::windows
