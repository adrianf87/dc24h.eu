#include "dc24h/api/http.hpp"
#include "dc24h/api/server.hpp"
#include "dc24h/logging/logger.hpp"
#include "dc24h/storage/file.hpp"

#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <future>
#include <iostream>
#include <limits>
#include <random>
#include <source_location>
#include <stdexcept>
#include <thread>

namespace {
thread_local const void* credential_observed{};
thread_local bool credential_erased{};
}

extern "C" void __real_OPENSSL_cleanse(void*, std::size_t);
extern "C" void __wrap_OPENSSL_cleanse(void* bytes, std::size_t size) {
    __real_OPENSSL_cleanse(bytes, size);
    if (bytes == credential_observed && size == 71) {
        const auto* start = static_cast<const char*>(bytes);
        credential_erased = std::all_of(start, start + size, [](char byte) { return byte == 0; });
        credential_observed = nullptr;
    }
}

namespace {
using namespace dc24h::api;
void require(bool condition, std::source_location at = std::source_location::current()) {
    if (!condition) { throw std::runtime_error("API assertion failed at line " + std::to_string(at.line())); }
}
template<typename Action> void rejects(Action action) {
    bool rejected = false;
    try { action(); } catch (const std::exception&) { rejected = true; }
    require(rejected);
}
void parser() {
    const std::string token(64, 'a');
    require(valid_token(token));
    require(!valid_token(std::string(63, 'a')));
    require(!valid_token(std::string(64, 'g')));
    require(authenticate("bEaReR " + token, token));
    require(!authenticate("Bearer " + std::string(64, 'b'), token));
    require(!authenticate("Bearer  " + token, token));
    require(!authenticate("Basic " + token, token));
    const std::string request = "GET /api/v1/status HTTP/1.1\r\nHost: local\r\nAuthorization: Bearer " + token + "\r\n\r\n";
    for (std::size_t i = 0; i < request.size(); ++i) {
        require(parse_request(std::string_view(request).substr(0, i)).state == ParseState::incomplete);
    }
    const auto good = parse_request(request);
    const std::string form_header="POST /api/v1/accounts HTTP/1.1\r\nHost: local\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\n\r\n";
    const auto form_request=form_header+"a=b%20c";
    for(std::size_t i=0;i<form_request.size();++i){require(parse_request(std::string_view(form_request).substr(0,i),true).state==ParseState::incomplete);}
    require(parse_request(form_request,true).request.body=="a=b%20c");
    require(parse_request(form_request).state==ParseState::invalid);
    require(parse_request(form_request+"x",true).state==ParseState::invalid);
    const auto form_with_size = [](std::string_view path, std::size_t size) {
        return "POST " + std::string(path) + " HTTP/1.1\r\nHost: local\r\n"
            "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: " + std::to_string(size) +
            "\r\n\r\n" + std::string(size, 'a');
    };
    const auto batch_form = form_with_size(stage4_admin_path, 8632);
    require(parse_request(batch_form, true).request.body.size() == 8632);
    require(parse_request(form_with_size("/api/v1/accounts", 8632), true).state == ParseState::invalid);
    require(parse_request(form_with_size(stage4_admin_path, max_stage4_admin_form_bytes + 1), true).state == ParseState::invalid);
    require(parse_request("GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\n\r\nx",true).state==ParseState::invalid);
    require(parse_request("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 01\r\n\r\nx",true).state==ParseState::invalid);
    require(good.state == ParseState::complete && good.request.target == "/api/v1/status");
    require(good.request.method == "GET" && authenticate(good.request.authorization, token));
    {
        auto credentials = parse_request(request);
        credential_observed = credentials.request.authorization.data();
        credentials.request.erase_credentials();
        require(credential_erased && credentials.request.authorization.empty());
    }
    require(parse_request(request + "x").state == ParseState::invalid);
    for (const std::string_view authority : {"localhost", "localhost:8080", "127.0.0.1:65535", "[::1]",
             "[2001:db8::1]:443", "[::ffff:192.0.2.1]", "[v1.name:part]", "encoded%2Dname"}) {
        require(parse_request("GET / HTTP/1.1\r\nHost: " + std::string(authority) + "\r\n\r\n").state == ParseState::complete);
    }
    for (const std::string_view authority : {"local:", "local:+1", "local:65536", "local:one", ":80", "local:80:81",
             "::1", "[::1", "[bad]:80", "[::1]extra", "[::1]:", "[::1]:65536", "x%2", "x%z0", "x?y", "x@y"}) {
        require(parse_request("GET / HTTP/1.1\r\nHost: " + std::string(authority) + "\r\n\r\n").state == ParseState::invalid);
    }
    for (const std::string value : {
        "GET / HTTP/1.0\r\nHost: x\r\n\r\n", "GET / HTTP/1.1\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: \r\n\r\n", "GET / HTTP/1.1\r\nHost: x,y\r\n\r\n",
        "GET //x HTTP/1.1\r\nHost: x\r\n\r\n", "GET http://x/ HTTP/1.1\r\nHost: x\r\n\r\n",
        "GET / HTTP/1.1\nHost: x\n\n", "GET / HTTP/1.1\rX", "GET / HTTP/1.1\r\nHost : x\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: x\r\nHOST: x\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 00\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: x\r\n folded\r\n\r\n",
    }) { require(parse_request(value).state == ParseState::invalid); }
    const std::string prefix = "GET / HTTP/1.1\r\nHost: x\r\nX-Pad: ";
    const auto boundary = prefix + std::string(max_header_bytes - prefix.size() - 4, 'a') + "\r\n\r\n";
    require(parse_request(boundary).state == ParseState::complete);
    require(parse_request(boundary + "x").state == ParseState::too_large);
    {
        RequestParser fragmented;
        Request parsed;
        for (std::size_t bytes = 1; bytes < boundary.size(); ++bytes) {
            require(fragmented.parse(std::string_view(boundary).substr(0, bytes), parsed) == ParseState::incomplete);
        }
        require(fragmented.parse(boundary, parsed) == ParseState::complete && parsed.method == "GET");
        require(fragmented.parse(boundary + "x", parsed) == ParseState::too_large);
    }
    {
        RequestParser fragmented;
        Request parsed;
        for (std::size_t bytes = 1; bytes < form_request.size(); ++bytes) {
            require(fragmented.parse(std::string_view(form_request).substr(0, bytes), parsed, {true}) == ParseState::incomplete);
            require(fragmented.headers_complete() == (bytes >= form_header.size()));
        }
        require(fragmented.parse(form_request, parsed, {true}) == ParseState::complete && parsed.body == "a=b%20c");
        parsed.erase_credentials();
        require(parsed.body.empty());
    }
    std::string headers = "GET / HTTP/1.1\r\nHost: x\r\n";
    for (unsigned int i = 0; i < 31; ++i) { headers += "X-" + std::to_string(i) + ": x\r\n"; }
    require(parse_request(headers + "\r\n").state == ParseState::complete);
    require(parse_request(headers + "Too-Many: x\r\n\r\n").state == ParseState::invalid);
    const auto grant = std::string(64, 'A');
    const auto granted = parse_request("GET / HTTP/1.1\r\nHost: x\r\nX-DC24H-Admin-Grant: " + grant + "\r\n\r\n");
    require(granted.state == ParseState::complete && granted.request.admin_grant == grant);
    require(parse_request("GET / HTTP/1.1\r\nHost: x\r\nX-DC24H-Admin-Grant: ab\r\n\r\n").state == ParseState::invalid);
    require(parse_request("GET / HTTP/1.1\r\nHost: x\r\nX-DC24H-Admin-Grant: " + grant + "\r\nX-DC24H-Admin-Grant: " + grant + "\r\n\r\n").state == ParseState::invalid);
    const auto session = std::string(32, 'a');
    const auto csrf = std::string(64, 'b');
    const auto bound = parse_request("POST / HTTP/1.1\r\nHost: x\r\nX-DC24H-Session: " + session + "\r\nX-DC24H-Csrf: " + csrf + "\r\n\r\n");
    require(bound.state == ParseState::complete && bound.request.admin_session == session && bound.request.admin_csrf == csrf);
    require(parse_request("GET / HTTP/1.1\r\nHost: x\r\nX-DC24H-Session: " + std::string(32, 'A') + "\r\n\r\n").state == ParseState::invalid);
    require(parse_request("GET / HTTP/1.1\r\nHost: x\r\nX-DC24H-Csrf: ab\r\n\r\n").state == ParseState::invalid);
    require(parse_request("GET / HTTP/1.1\r\nHost: x\r\nX-DC24H-Session: " + session + "\r\nX-DC24H-Session: " + session + "\r\n\r\n").state == ParseState::invalid);
    const auto head = response(405, "{}", true);
    require(head.ends_with("\r\n\r\n") && head.find("Allow: GET") != std::string::npos);
    require(response(401, "{}").find("WWW-Authenticate: Bearer") != std::string::npos);
    std::mt19937 random(0x019);
    for (unsigned int iteration = 0; iteration < 5000; ++iteration) {
        std::string value(random() % 9000, ' ');
        for (auto& c : value) { c = static_cast<char>(random() & 255); }
        (void)parse_request(value);
    }
}
void dashboard_contract() {
    const auto zero = dashboard_json(Snapshot{});
    require(zero ==
        "{\"schema\":1,\"core_running\":false,\"database_enabled\":false,\"uptime_seconds\":\"0\","
        "\"users_online\":\"0\",\"users_peak\":\"0\",\"users_logins\":\"0\","
        "\"connections_active\":\"0\",\"connections_peak\":\"0\",\"connections_accepted\":\"0\","
        "\"connections_rejected\":\"0\",\"connections_closed\":\"0\",\"security_rejected\":\"0\","
        "\"security_closed\":\"0\",\"adc_frames\":\"0\",\"adcs_handshakes\":\"0\","
        "\"bytes_received\":\"0\",\"bytes_sent\":\"0\",\"chat_received\":\"0\",\"chat_public\":\"0\","
        "\"chat_private\":\"0\",\"chat_rejected\":\"0\",\"chat_flood_limited\":\"0\","
        "\"chat_errors\":\"0\",\"chat_queued\":\"0\",\"chat_unavailable\":\"0\",\"chat_refused\":\"0\","
        "\"search_queries\":\"0\",\"search_routed\":\"0\",\"search_rejected\":\"0\","
        "\"search_results\":\"0\",\"search_tracked\":\"0\",\"transfers_ctm\":\"0\",\"transfers_rcm\":\"0\","
        "\"transfers_peer_unsupported\":\"0\",\"transfers_peer_failed\":\"0\","
        "\"kicks_succeeded\":\"0\",\"kicks_refused\":\"0\",\"mutes_applied\":\"0\","
        "\"mutes_public_blocked\":\"0\",\"mutes_private_blocked\":\"0\"}");
    require(zero.size() < 900);
    Snapshot value{};
    value.core_running = true;
    value.database_enabled = true;
    value.uptime_seconds = 3661;
    value.online_users = 4;
    value.peak_online_users = 6;
    value.successful_logins = 23;
    value.active_connections = 7;
    value.peak_connections = 9;
    value.accepted_connections = 48;
    value.rejected_connections = 5;
    value.closed_connections = 41;
    value.security_rejected = 2;
    value.security_closed = 1;
    value.adc_frames = 144;
    value.adcs_handshakes = 3;
    value.received_bytes = std::numeric_limits<std::uint64_t>::max();
    value.sent_bytes = 8192;
    value.chat.values[0] = 12;
    value.chat.values[1] = 5;
    value.chat.values[2] = 3;
    value.chat.values[3] = 2;
    value.chat.values[4] = 1;
    value.chat.values[5] = 1;
    value.chat.values[6] = std::numeric_limits<std::uint64_t>::max();
    value.chat.values[7] = 2;
    value.chat.values[8] = 3;
    value.search.values[0] = 1;
    value.search.values[1] = 2;
    value.search.values[2] = 3;
    value.search.values[10] = 11;
    value.search.tracked_searches = 4;
    value.transfers.values[0] = 8;
    value.transfers.values[10] = 9;
    value.transfers.values[20] = 10;
    value.transfers.values[21] = 11;
    value.kick.values[1] = 12;
    value.kick.values[2] = 13;
    value.mute.values[1] = 14;
    value.mute.values[6] = 15;
    value.mute.values[7] = 16;
    const auto json = dashboard_json(value);
    require(json.find("\"core_running\":true") != std::string::npos);
    require(json.find("\"database_enabled\":true") != std::string::npos);
    require(json.find("\"uptime_seconds\":\"3661\"") != std::string::npos);
    require(json.find("\"users_logins\":\"23\"") != std::string::npos);
    require(json.find("\"bytes_received\":\"18446744073709551615\"") != std::string::npos);
    require(json.find("\"bytes_sent\":\"8192\"") != std::string::npos);
    require(json.find("\"chat_received\":\"12\"") != std::string::npos);
    require(json.find("\"chat_public\":\"5\"") != std::string::npos);
    require(json.find("\"chat_flood_limited\":\"1\"") != std::string::npos);
    require(json.find("\"chat_errors\":\"1\"") != std::string::npos);
    require(json.find("\"chat_queued\":\"18446744073709551615\"") != std::string::npos);
    require(json.find("\"chat_unavailable\":\"2\"") != std::string::npos);
    require(json.find("\"chat_refused\":\"3\"") != std::string::npos);
    require(json.find("\"search_queries\":\"1\"") != std::string::npos);
    require(json.find("\"search_routed\":\"2\"") != std::string::npos);
    require(json.find("\"search_rejected\":\"3\"") != std::string::npos);
    require(json.find("\"search_results\":\"11\"") != std::string::npos);
    require(json.find("\"search_tracked\":\"4\"") != std::string::npos);
    require(json.find("\"transfers_ctm\":\"8\"") != std::string::npos);
    require(json.find("\"transfers_rcm\":\"9\"") != std::string::npos);
    require(json.find("\"transfers_peer_unsupported\":\"10\"") != std::string::npos);
    require(json.find("\"transfers_peer_failed\":\"11\"") != std::string::npos);
    require(json.find("\"kicks_succeeded\":\"12\"") != std::string::npos);
    require(json.find("\"kicks_refused\":\"13\"") != std::string::npos);
    require(json.find("\"mutes_applied\":\"14\"") != std::string::npos);
    require(json.find("\"mutes_public_blocked\":\"15\"") != std::string::npos);
    require(json.find("\"mutes_private_blocked\":\"16\"") != std::string::npos);
    require(json.find("password") == std::string::npos);
    require(json.find("nickname") == std::string::npos);
}
void lifecycle() {
    char name[] = "/tmp/dc24h-api-unit-XXXXXX";
    require(::mkdtemp(name) != nullptr);
    const auto dir = std::filesystem::path(name);
    struct Cleanup { std::filesystem::path dir; ~Cleanup() { std::filesystem::remove_all(dir); } } cleanup{dir};
    const auto token = dir / "admin.token";
    { std::ofstream stream(token); stream << std::string(64, 'a') << '\n'; }
    require(::chmod(token.c_str(), 0600) == 0);
    Options options{true, (dir / "admin.sock").string(), token.string(), 16, 1};
    validate(options);
    for (const auto n : {0U, 129U}) { auto bad = options; bad.max_connections = n; rejects([&] { validate(bad); }); }
    for (const auto n : {0U, 31U}) { auto bad = options; bad.request_timeout = n; rejects([&] { validate(bad); }); }
    { auto bad = options; bad.socket_path = "relative.sock"; rejects([&] { validate(bad); }); }
    dc24h::logging::Logger logger;
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, options.socket_path.c_str(), options.socket_path.size() + 1);
    const auto connect = [&] {
        dc24h::storage::FileDescriptor peer(::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
        require(bool(peer));
        const timeval timeout{3, 0};
        require(::setsockopt(peer.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
        require(::connect(peer.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0);
        return peer;
    };
    const auto send_request = [](int peer, std::string_view path) {
        const auto wire = "GET " + std::string(path) + " HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer " +
            std::string(64, 'a') + "\r\n\r\n";
        require(::send(peer, wire.data(), wire.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(wire.size()));
    };
    const auto read_reply = [](int peer) {
        std::string reply;
        std::array<char, 512> bytes{};
        for (ssize_t received; (received = ::recv(peer, bytes.data(), bytes.size(), 0)) > 0;) {
            reply.append(bytes.data(), static_cast<std::size_t>(received));
        }
        return reply;
    };
    constexpr std::int64_t sample_time = 1'700'000'000'000;
    std::atomic<int> readiness{};
    const auto status = [&] {
        const auto stage = readiness.load();
        Snapshot state;
        state.core_running = state.listeners_started = stage != 0;
        state.listeners_ready = stage == 1 || stage == 3;
        state.accept_cooldown = stage == 2;
        state.accept_pauses = stage >= 2 ? 1 : 0;
        if (stage != 0) {
            state.observed_unix_ms = sample_time;
            state.observed_at = std::chrono::steady_clock::now() - std::chrono::seconds(2);
            state.observed_uptime_ms = 1250;
        }
        if (stage == 2) {
            state.search.values[6] = std::numeric_limits<std::uint64_t>::max();
            state.search.values[7] = 9'007'199'254'740'991;
            state.search.values[8] = 9'007'199'254'740'992;
        }
        return state;
    };
    {
        Server never_started(logger, options, status, [] {});
        require(!std::filesystem::exists(options.socket_path));
    }
    {
        Server server(logger, options, status, [] {});
        server.start();
        struct stat state{};
        require(::lstat(options.socket_path.c_str(), &state) == 0 && S_ISSOCK(state.st_mode));
        require((state.st_mode & 0777) == 0600);
        rejects([&] { server.start(); });
        const auto request = [&](std::string_view path) {
            const auto peer = connect();
            send_request(peer.get(), path);
            return read_reply(peer.get());
        };
        require(request("/api/v1/ready").find("{\"error\":\"not_ready\"}") != std::string::npos);
        const auto starting = request("/api/v1/status");
        require(starting.starts_with("HTTP/1.1 200 "));
        require(starting.find("\"observation\":") == std::string::npos);
        require(starting.find("\"observation_age_ms\":") == std::string::npos);
        require(starting.find("\"observation_uptime_ms\":") == std::string::npos);
        require(starting.find("\"statistics_exact\":") == std::string::npos);
        readiness = 1;
        require(request("/api/v1/ready").starts_with("HTTP/1.1 200 "));
        readiness = 2;
        require(request("/api/v1/ready").starts_with("HTTP/1.1 503 "));
        require(request("/api/v1/health").starts_with("HTTP/1.1 200 "));
        const auto cooldown = request("/api/v1/status");
        require(cooldown.find("\"observed_unix_ms\":" + std::to_string(sample_time)) != std::string::npos);
        require(cooldown.find("\"observation_uptime_ms\":1250") != std::string::npos);
        require(cooldown.find("\"query_queued\":18446744073709551615") != std::string::npos);
        require(cooldown.find("\"statistics_exact\":{\"query_queued\":\"18446744073709551615\","
                              "\"query_refused\":\"9007199254740992\"}") != std::string::npos);
        const auto age = cooldown.find("\"observation_age_ms\":");
        require(age != std::string::npos);
        require(std::stoull(cooldown.substr(age + std::string_view("\"observation_age_ms\":").size())) >= 2000);
        require(cooldown.find("\"listeners_started\":true,\"accepting\":false,\"accept_cooldown\":true,") != std::string::npos);
        require(cooldown.find("\"accept_pauses\":1") != std::string::npos);
        readiness = 3;
        require(request("/api/v1/ready").starts_with("HTTP/1.1 200 "));
        Server rival(logger, options, status, [] {});
        rejects([&] { rival.start(); });
        require(std::filesystem::exists(options.socket_path));
    }
    require(!std::filesystem::exists(options.socket_path));
    {
        std::stop_source shutdown;
        std::atomic<unsigned> directory_reads{};
        Server server(logger, options, status, [] {}, {}, [&] {
            if (++directory_reads == 2) { shutdown.request_stop(); }
            return dc24h::users::PresenceDirectory{};
        }, {}, {}, {}, {}, {}, shutdown.get_token());
        server.start();
        const auto request_users = [&] {
            const auto peer = connect();
            send_request(peer.get(), "/api/v1/users");
            return read_reply(peer.get());
        };
        require(request_users().starts_with("HTTP/1.1 200 "));
        for (int attempt = 0; attempt < 2; ++attempt) {
            const auto reply = request_users();
            require(reply.starts_with("HTTP/1.1 503 "));
            require(reply.ends_with("{\"error\":\"shutting_down\"}\n"));
        }
        require(directory_reads.load() == 2);
    }
    {
        using namespace std::chrono_literals;
        auto slow_options = options;
        slow_options.request_timeout = 3;
        std::promise<void> handler_entered;
        auto entered = handler_entered.get_future();
        Server server(logger, slow_options, [&] {
            handler_entered.set_value();
            std::this_thread::sleep_for(650ms);
            return Snapshot{};
        }, [] {});
        server.start();
        // The worker accepts this peer first. Its headers arrive while
        // the second peer's authenticated handler is occupying the worker.
        const auto waiting = connect();
        const auto busy = connect();
        send_request(busy.get(), "/api/v1/status");
        require(entered.wait_for(2s) == std::future_status::ready);
        send_request(waiting.get(), "/api/v1/health");
        require(read_reply(busy.get()).starts_with("HTTP/1.1 200 "));
        require(read_reply(waiting.get()).starts_with("HTTP/1.1 200 "));
    }
    {
        using namespace std::chrono_literals;
        auto concurrent_options = options;
        concurrent_options.request_timeout = 5;
        std::promise<void> initial_entered, release_initial, slow_entered, release_slow;
        auto initial_started = initial_entered.get_future();
        auto initial_release = release_initial.get_future();
        auto slow_started = slow_entered.get_future();
        auto slow_release = release_slow.get_future();
        unsigned observations{};
        Server server(logger, concurrent_options, [&] {
            if (++observations == 1) {
                initial_entered.set_value();
                initial_release.wait_for(5s);
            } else {
                slow_entered.set_value();
                slow_release.wait_for(5s);
            }
            return Snapshot{};
        }, [] {});
        server.start();
        const auto slow = connect();
        const auto fast = connect();
        const auto initial = connect();
        send_request(initial.get(), "/api/v1/status");
        require(initial_started.wait_for(2s) == std::future_status::ready);
        // Both client requests become readable while the status handler is busy.
        send_request(slow.get(), "/api/v1/ready");
        send_request(fast.get(), "/api/v1/health");
        release_initial.set_value();
        require(slow_started.wait_for(2s) == std::future_status::ready);
        std::array<char, 512> bytes{};
        const auto received = ::recv(fast.get(), bytes.data(), bytes.size(), MSG_DONTWAIT);
        release_slow.set_value();
        require(received > 0);
        const auto reply = std::string(bytes.data(), static_cast<std::size_t>(received)) + read_reply(fast.get());
        require(reply.starts_with("HTTP/1.1 200 ") && reply.ends_with("{\"status\":\"ok\"}\n"));
        require(read_reply(slow.get()).starts_with("HTTP/1.1 503 "));
    }
    // Shutdown must preserve a replacement at the same pathname.
    {
        Server server(logger, options, status, [] {}); server.start();
        std::filesystem::rename(options.socket_path, dir / "moved.sock");
        { std::ofstream replacement(options.socket_path); replacement << "KEEP"; }
    }
    require(std::filesystem::is_regular_file(options.socket_path));
    std::filesystem::remove(options.socket_path);
    // The standalone maintenance service can opt out of automatic recovery.
    std::atomic<bool> stopped{false};
    {
        Server server(logger, options, []() -> Snapshot { throw std::runtime_error("PRIVATE_CALLBACK"); },
                      [&] { stopped.store(true); });
        server.start();
        const auto peer = connect();
        send_request(peer.get(), "/api/v1/status");
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (!stopped.load() && std::chrono::steady_clock::now() < deadline) { std::this_thread::sleep_for(std::chrono::milliseconds(10)); }
        require(server.failed() && stopped.load());
    }
    require(!std::filesystem::exists(options.socket_path));
}
void database_observations() {
    using namespace std::chrono_literals;
    const auto startup = std::chrono::system_clock::time_point{100s};
    const auto elapsed = std::chrono::steady_clock::time_point{16s};
    DatabaseObservation database{true, startup};
    require(!database.ban_scheduler.checked_at && !database.ban_scheduler.last_success_at);
    require(!database.ban_scheduler_wait);

    const auto success = startup + 1s;
    const auto first = database.record(true, true, success);
    require(!first.reachability && !first.scheduler);
    require(database.ban_scheduler.checked_at == success && database.ban_scheduler.last_success_at == success);

    const auto busy = startup + 2s;
    const auto deferred = database.record(true, std::nullopt, busy, elapsed);
    require(!deferred.reachability && !deferred.scheduler && database.checked_at == busy);
    require(database.ban_scheduler.checked_at == success && database.ban_scheduler_wait);
    require(database.ban_scheduler_wait->since == busy && database.ban_scheduler_wait->started == elapsed);
    // A wall-clock correction must preserve the initial UTC and monotonic observations.
    require(!database.record(true, std::nullopt, busy - 2s, elapsed + 1s).scheduler);
    require(database.ban_scheduler_wait && database.ban_scheduler_wait->since == busy &&
        database.ban_scheduler_wait->started == elapsed);

    // Polls use wall time, which can move backward between checks.
    const auto failure = startup - 2s;
    const auto down = database.record(true, false, failure);
    require(!down.reachability && down.scheduler && !database.ban_scheduler.healthy);
    require(!database.ban_scheduler_wait);
    require(database.ban_scheduler.checked_at == failure && database.ban_scheduler.last_success_at == success);
    require(!database.record(true, false, failure + 1s).scheduler);

    const auto recovery = startup - 500ms;
    const auto up = database.record(true, true, recovery);
    require(!up.reachability && up.scheduler && database.ban_scheduler.healthy);
    require(database.ban_scheduler.checked_at == recovery && database.ban_scheduler.last_success_at == recovery);

    PolicyRefreshObservation account;
    require(account.record(false, failure) && !account.last_success_at);
    require(account.record(true, recovery) && account.last_success_at == recovery);
}

void users_contract() {
    dc24h::users::PresenceDirectory empty;
    require(users_json(empty) == "{\"schema\":1,\"truncated\":false,\"users\":[]}\n");
    dc24h::users::PresenceDirectory filled;
    filled.count = 1;
    auto& user = filled.users[0];
    user.session_id = std::numeric_limits<std::uint64_t>::max();
    std::memcpy(user.sid.data(), "ABCD", 4);
    const std::string nickname = "a\"b\\c";
    std::memcpy(user.nickname.data(), nickname.data(), nickname.size());
    user.nickname_len = static_cast<std::uint8_t>(nickname.size());
    user.transport = dc24h::users::Transport::adcs;
    user.role = dc24h::accounts::Role::owner;
    user.public_muted = true;
    const auto body = users_json(filled);
    require(body.find("\"session\":\"18446744073709551615\"") != std::string::npos);
    require(body.find("\"sid\":\"ABCD\"") != std::string::npos);
    require(body.find("\"nickname\":\"a\\\"b\\\\c\"") != std::string::npos);
    require(body.find("\"transport\":\"adcs\"") != std::string::npos);
    require(body.find("\"role\":\"owner\"") != std::string::npos);
    require(body.find("\"public_muted\":true") != std::string::npos);
    require(body.find("\"private_muted\":false") != std::string::npos);
    require(body.find("cid") == std::string::npos);
    require(body.find("password") == std::string::npos);
    require(body.find("email") == std::string::npos);
    user.nickname[0] = '\n';
    user.nickname_len = 1;
    const auto rejected = users_json(filled);
    require(rejected.find("\"truncated\":true") != std::string::npos);
    require(rejected.find("nickname") == std::string::npos);
    user.nickname[0] = 'a';
    user.nickname_len = 1;
    std::memcpy(user.sid.data(), "A00D", 4);
    const auto bad_sid = users_json(filled);
    require(bad_sid.find("\"truncated\":true") != std::string::npos);
    require(bad_sid.find("nickname") == std::string::npos);

    std::memcpy(user.sid.data(), "ABCD", 4);
    user.nickname[0] = static_cast<char>(0xff);
    require(users_json(filled) == "{\"schema\":1,\"truncated\":true,\"users\":[]}\n");
    user.nickname[0] = 'a';
    user.session_id = 0;
    require(users_json(filled) == "{\"schema\":1,\"truncated\":true,\"users\":[]}\n");

    dc24h::users::PresenceDirectory full;
    full.count = static_cast<std::uint32_t>(full.users.size());
    constexpr std::string_view symbols = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    for (std::size_t index = 0; index < full.users.size(); ++index) {
        auto& row = full.users[index];
        row.session_id = std::numeric_limits<std::uint64_t>::max() - index;
        row.sid = {'A', 'B', symbols[index / symbols.size()], symbols[index % symbols.size()]};
        row.nickname.fill('\\');
        row.nickname[0] = row.sid[2];
        row.nickname[1] = row.sid[3];
        row.nickname_len = static_cast<std::uint8_t>(row.nickname.size());
        row.role = dc24h::accounts::Role::administrator;
        row.transport = dc24h::users::Transport::adcs;
    }
    const std::string instance(32, 'f');
    const auto full_body = users_json(full, instance);
    require(full_body.size() > 16 * 1024 && full_body.size() < 20 * 1024);
    require(full_body.find("\"truncated\":false") != std::string::npos);
    for (const auto& row : full.users) {
        require(full_body.find("\"session\":\"" + std::to_string(row.session_id) + '"') != std::string::npos);
    }
    require(full_body.ends_with(",\"moderation_instance\":\"" + instance + "\"}\n"));
    ++full.count;
    require(users_json(full).find("\"truncated\":true") != std::string::npos);
}
}
int main() {
    try {
        parser();
        dashboard_contract();
        database_observations();
        users_contract();
        lifecycle();
        std::cout << "API parser, authentication, dashboard, users and lifecycle OK\n";
    }
    catch (const std::exception& error) { std::cerr << error.what() << '\n'; return 1; }
}
