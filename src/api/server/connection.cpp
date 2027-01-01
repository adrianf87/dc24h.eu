#include "impl.hpp"

namespace dc24h::api::server_detail {

unsigned http_status(std::string_view reply) noexcept {
    constexpr std::string_view prefix = "HTTP/1.1 ";
    if (!reply.starts_with(prefix) || reply.size() < prefix.size() + 3) { return 0; }
    const auto code = reply.substr(prefix.size(), 3);
    unsigned status{};
    const auto [end, error] = std::from_chars(code.data(), code.data() + code.size(), status);
    return error == std::errc{} && end == code.data() + code.size() ? status : 0;
}

std::string_view logged_method(std::string_view method) noexcept {
    constexpr std::array<std::string_view, 7> methods{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"};
    return std::ranges::find(methods, method) == methods.end() ? std::string_view("other") : method;
}

} // namespace dc24h::api::server_detail

namespace dc24h::api {
using namespace server_detail;

bool Server::Impl::receive(Peer& peer) {
    const auto count = ::recv(peer.fd.get(), peer.input.data() + peer.received, peer.input.size() - peer.received, 0);
    if (count == 0) { return false; }
    if (count < 0) { return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR; }
    peer.received += static_cast<std::size_t>(count);
    const std::string_view input(peer.input.data(), peer.received);
    const auto state = peer.parser.parse(input, peer.request, {bool(accounts), form_paths});
    std::string_view operation;
    if (state == ParseState::invalid) {
        operation = "invalid";
        peer.output = response(400, "{\"error\":\"bad_request\"}\n");
    } else if (state == ParseState::too_large) {
        operation = "too_large";
        peer.output = response(431, "{\"error\":\"headers_too_large\"}\n");
    } else if (peer.parser.headers_complete() && (!peer.authorized || state == ParseState::complete)) {
        check_token();
        // Recheck at dispatch in case the token rotated while a form body arrived.
        peer.authorized = token_available && authenticate(peer.request.authorization, {token.data(), token.size()});
        if (!peer.authorized) {
            ++counters.authentication_rejected;
            operation = "authentication";
            peer.output = response(401, "{\"error\":\"unauthorized\"}\n", peer.request.method == "HEAD");
        } else if (state == ParseState::complete) {
            operation = "unmatched";
            const auto started_at = Clock::now();
            peer.output = dispatch(peer.request, peer.pid, operation);
            handler_time += Clock::now() - started_at;
        }
    }
    if (!peer.output.empty()) {
        peer.output_ready = Clock::now();
        if (logger.connection_json_enabled()) {
            const auto code = http_status(peer.output);
            if (state == ParseState::invalid || state == ParseState::too_large) {
                logger.event_json(JsonCategory::api, "api_request", {{"operation", operation}, {"status", code}});
            } else {
                logger.event_json(JsonCategory::api, "api_request", {
                    {"operation", operation}, {"method", logged_method(peer.request.method)}, {"status", code},
                });
            }
        }
        peer.erase_input();
    }
    return true;
}

bool Server::Impl::service(Peer& peer, short events) {
    const auto now = Clock::now();
    const auto timeout = std::chrono::seconds(options.request_timeout);
    if (peer.output.empty()) {
        const auto elapsed = now - peer.accepted;
        // While another authenticated handler runs, the worker cannot read
        // this peer's headers. The total request deadline still applies.
        if (elapsed >= timeout || (!peer.authorized &&
            elapsed - (handler_time - peer.handler_time_at_accept) >= header_timeout)) {
            if (!peer.authorized) { ++counters.pre_auth_timeouts; }
            return false;
        }
    } else if (now - peer.output_ready >= (peer.authorized ? timeout : header_timeout)) {
        return false;
    }
    if ((events & (POLLERR | POLLNVAL)) != 0) { return false; }
    const bool reading = peer.output.empty();
    if (reading && (events & (POLLIN | POLLHUP)) != 0 && !receive(peer)) { return false; }
    // Try the nonblocking write before another handler can occupy the worker.
    if (!peer.output.empty() && (reading || (events & (POLLOUT | POLLHUP)) != 0)) {
        const auto count = ::send(peer.fd.get(), peer.output.data() + peer.sent, peer.output.size() - peer.sent, MSG_NOSIGNAL);
        if (count == 0) { return false; }
        if (count < 0) { return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR; }
        peer.sent += static_cast<std::size_t>(count);
        if (peer.sent == peer.output.size()) { return false; }
    }
    return true;
}

} // namespace dc24h::api

