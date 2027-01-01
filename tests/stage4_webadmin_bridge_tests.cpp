#include "maxmind_fixtures.hpp"
#include "process_test_command.hpp"
#include "webadmin_bridge.hpp"
#include "../src/operations/private_files.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdlib>
#include <ctime>
#include <mutex>
#include <optional>
#include <signal.h>
#include <poll.h>
#include <sstream>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <iostream>
#include <unistd.h>

namespace {
using namespace process_test;
using dc24h::stage4::BridgePaths;
using dc24h::stage4::BridgeServer;
using dc24h::stage4::checked_hub_credentials;
using Fields = std::map<std::string, std::string>;
using Json = nlohmann::json;

const std::string auth_token(64, 'd');
const std::string live_token(64, 'e');
const std::string owner(64, 'a');
const std::string staff(64, 'b');
const std::string denied(64, 'c');
constexpr std::array editions{"GeoLite2-ASN", "GeoLite2-City", "GeoLite2-Country"};
constexpr std::string_view databases = "/api/v1/stage4/hub/maxminddb";
constexpr std::string_view automatic = "/api/v1/stage4/hub/maxminddb/automatic";
constexpr auto digest = "X-DC24H-Stage4-Session-Digest";
constexpr auto form_type = "application/x-www-form-urlencoded";

mode_t permissions(const fs::path& entry) {
    return static_cast<mode_t>(fs::status(entry).permissions()) & 0777;
}

struct Request {
    std::string method;
    std::string target;
    std::string authorization;
    std::string body;
};

Request read_request(const Fd& socket) {
    const timeval window{5, 0};
    require(::setsockopt(socket.get(), SOL_SOCKET, SO_RCVTIMEO, &window, sizeof(window)) == 0,
            "Cannot bound upstream reads");
    std::string wire;
    std::size_t end;
    const auto read = [&] {
        std::array<char, 4096> chunk{};
        const auto size = ::recv(socket.get(), chunk.data(), chunk.size(), 0);
        require(size > 0, "Upstream HTTP request ended early");
        wire.append(chunk.data(), static_cast<std::size_t>(size));
        require(wire.size() <= 65536, "Upstream HTTP request is too large");
    };
    while ((end = wire.find("\r\n\r\n")) == wire.npos) {
        read();
    }
    Request request;
    std::size_t length = 0;
    std::istringstream headers(wire.substr(0, end));
    require(static_cast<bool>(headers >> request.method >> request.target), "Invalid upstream HTTP request line");
    for (std::string line; std::getline(headers, line);) {
        if (line.ends_with('\r')) {
            line.pop_back();
        }
        if (line.starts_with("Content-Length: ")) {
            length = std::stoul(line.substr(16));
        } else if (line.starts_with("Authorization: ")) {
            request.authorization = line.substr(15);
        }
    }
    require(length <= 16384, "Unexpected upstream HTTP body limit");
    while (wire.size() - end - 4 < length) {
        read();
    }
    request.body = wire.substr(end + 4, length);
    return request;
}

class Upstream {
public:
    explicit Upstream(const fs::path& path) : listener_(listen_unix(path)) {
        require(::chmod(path.c_str(), 0600) == 0, "Cannot protect upstream socket");
        worker_ = std::jthread([this](std::stop_token stop) {
            try {
                while (!stop.stop_requested()) {
                    pollfd ready{listener_.get(), POLLIN, 0};
                    const auto result = ::poll(&ready, 1, 50);
                    if (result == 0 || (result < 0 && errno == EINTR)) {
                        continue;
                    }
                    require(result == 1 && (ready.revents & POLLIN), "Cannot poll upstream socket");
                    const Fd peer(::accept4(listener_.get(), nullptr, nullptr, SOCK_CLOEXEC));
                    require(peer.get() >= 0, "Cannot accept upstream connection");
                    auto request = read_request(peer);
                    const auto [status, response] = reply(request);
                    std::string interim;
                    std::string headers;
                    std::size_t declared_length;
                    {
                        const std::lock_guard lock(mutex_);
                        requests_.push_back(std::move(request));
                        interim = interim_response_;
                        headers = response_headers_;
                        declared_length = response_length_.value_or(response.size());
                    }
                    send_all(peer.get(), interim + "HTTP/1.1 " + std::to_string(status) + " Fixture\r\n" + headers +
                        "Content-Length: " + std::to_string(declared_length) + "\r\n\r\n" + response);
                }
            } catch (...) {
                const std::lock_guard lock(mutex_);
                error_ = std::current_exception();
            }
        });
    }

    std::vector<Request> seen() const {
        const std::lock_guard lock(mutex_);
        if (error_) {
            std::rethrow_exception(error_);
        }
        return requests_;
    }

    void set_response_headers(std::string headers, std::optional<std::size_t> declared_length = std::nullopt,
                              std::string interim = {}) {
        const std::lock_guard lock(mutex_);
        response_headers_ = std::move(headers);
        response_length_ = declared_length;
        interim_response_ = std::move(interim);
    }

private:
    static std::pair<int, std::string> reply(const Request& request) {
        if (request.target == "/api/v1/stage4/admin" && request.body.starts_with("operation=maxminddb.")) {
            if (request.body.ends_with("session_digest=" + denied)) {
                return {401, R"({"error":"unauthorized"})"};
            }
            if (request.body.starts_with("operation=maxminddb.install&") &&
                !request.body.ends_with("session_digest=" + owner)) {
                return {403, R"({"error":"forbidden"})"};
            }
            return {200, R"({"authorized":true})"};
        }
        return {200, R"({"schema":2,"safe":true})"};
    }

    Fd listener_;
    mutable std::mutex mutex_;
    std::vector<Request> requests_;
    std::string response_headers_ = "Content-Type: application/json\r\n";
    std::optional<std::size_t> response_length_;
    std::string interim_response_;
    std::exception_ptr error_;
    std::jthread worker_;
};

struct Reply {
    int status;
    std::string body;

    Json json() const { return Json::parse(body); }
};

class Fixture {
public:
    explicit Fixture(uid_t peer = ::geteuid())
        : paths{root.path / "bridge.sock", {make_socket_path("hub"), root.path / "hub/api.token"},
                {make_socket_path("live"), root.path / "live/api.token"}},
          upstream(paths.authority.socket), token_file(paths.authority.token), bridge_socket(paths.socket),
          server(paths, peer, authority()), thread([&](std::stop_token stop) { server.run(stop, false); }) {}

    Reply request(const char* method, std::string_view target, Fields headers = {}, std::string_view body = {},
                  bool keep_write_open = false) const {
        const Fd socket(::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
        sockaddr_un address{};
        address.sun_family = AF_UNIX;
        const auto& file = bridge_socket.native();
        require(file.size() < sizeof(address.sun_path), "Bridge fixture socket path is too long");
        std::copy(file.begin(), file.end(), address.sun_path);
        if (::connect(socket.get(), reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
            return {0, {}};
        }
        const timeval timeout{10, 0};
        require(::setsockopt(socket.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0,
                "Cannot set bridge fixture socket timeout");
        auto wire = std::string(method) + " " + std::string(target) + " HTTP/1.1\r\nHost: localhost\r\n";
        if (!body.empty() && !headers.contains("Content-Length")) {
            headers.emplace("Content-Length", std::to_string(body.size()));
        }
        for (const auto& [key, value] : headers) {
            wire += key + ": " + value + "\r\n";
        }
        wire += "\r\n";
        wire += body;
        for (std::size_t offset = 0; offset < wire.size();) {
            const auto sent = ::send(socket.get(), wire.data() + offset, wire.size() - offset, MSG_NOSIGNAL);
            if (sent <= 0) {
                break;
            }
            offset += static_cast<std::size_t>(sent);
        }
        if (!keep_write_open) { (void)::shutdown(socket.get(), SHUT_WR); }
        std::string response;
        for (std::array<char, 4096> block{};;) {
            const auto size = ::recv(socket.get(), block.data(), block.size(), 0);
            if (size <= 0) {
                if (size < 0 && errno != ECONNRESET) {
                    throw std::runtime_error("Bridge fixture I/O failed");
                }
                break;
            }
            response.append(block.data(), static_cast<std::size_t>(size));
            require(response.size() <= 65536 + 4096, "Oversized bridge fixture response");
        }
        if (response.empty()) {
            return {0, {}};
        }
        if (keep_write_open) {
            require(::send(socket.get(), "x", 1, MSG_NOSIGNAL | MSG_DONTWAIT) == 1,
                    "Bridge closed the upload reader before the client received the refusal");
        }
        std::istringstream first(response);
        std::string version;
        int status = 0;
        const auto end = response.find("\r\n\r\n");
        require((first >> version >> status) && end != response.npos, "Malformed bridge fixture response");
        return {status, response.substr(end + 4)};
    }

    void expect(std::string_view target, int status, const char* method = "GET",
                Fields headers = {}, std::string_view body = {}) const {
        require(request(method, target, headers, body).status == status, "Unexpected bridge status for " + std::string(target));
    }

    void early_denial(std::string_view target, int status, Fields headers, std::string_view body) const {
        const auto response = request("POST", target, headers, body);
        require(response.status == status || response.status == 0, "Early bridge refusal returned an unexpected status");
    }

    Reply install(long long epoch, bool wrong_city = false, const std::string& who = owner) const;
    Reply configure(std::string_view body, const std::string& who = owner) const {
        return request("POST", automatic, {{digest, who}, {"Content-Type", form_type}}, body);
    }

    const TestDirectory root{"dc24h-stage4-bridge"};
    const BridgePaths paths;
    Upstream upstream;
    const fs::path token_file;
    const fs::path bridge_socket;

private:
    fs::path make_socket_path(const char* name) {
        const auto directory = root.path / name;
        fs::create_directory(directory);
        require(::chmod(directory.c_str(), 0700) == 0, "Cannot protect bridge fixture directory");
        return directory / "api.sock";
    }

    std::string authority() const {
        write_private_file(token_file, auth_token + '\n');
        return checked_hub_credentials(paths.authority, ::geteuid());
    }

    BridgeServer server;
    const std::jthread thread;
};

void check_request(const Request& request, std::string_view method, std::string_view path, const std::string& token) {
    require(request.method == method && request.target == path, "Unexpected upstream HTTP route");
    require(request.authorization == "Bearer " + token, "Unexpected upstream bearer");
}

void tls_routes() {
    const Fixture fixture;
    constexpr auto target = "/api/v1/stage4/tls/renewal";
    const Fields form{{"Content-Type", form_type}};
    fixture.expect(target, 200, "POST", form, "operation=status");
    fixture.early_denial("/api/v1/tls/reload", 404, form, "operation=status");
    fixture.early_denial("/api/v1/stage4/tls/renewal/check", 404, form, "operation=status");
    fixture.expect(target, 404);
    const auto seen = fixture.upstream.seen();
    require(seen.size() == 1, "The bridge forwarded extra TLS requests");
    check_request(seen.front(), "POST", target, auth_token);
}

void allowlist() {
    const Fixture fixture;
    require(permissions(fixture.bridge_socket) == 0660, "Unexpected bridge socket mode");
    const auto reply = fixture.request("POST", "/api/v1/admin/access",
        {{"Content-Type", form_type}, {"Authorization", "Bearer attacker"}}, "proof=synthetic");
    require(reply.status == 200 && reply.json().at("safe") == true, "Bridge did not reach authorization upstream");
    for (const auto* target : {"/api/v1/management", "/api/v1/status", "/api/v1/stage4/identity-summary"}) {
        fixture.expect(target, 200);
    }
    for (const auto* target : {"/api/v1/accounts", "/api/v1/users", "/api/v1/admin/access"}) {
        fixture.expect(target, 404);
    }
    for (const auto* target : {"/api/v1/stage4/identity-summary", "/api/v1/management"}) {
        fixture.expect(target, 404, "POST");
    }
    const auto seen = fixture.upstream.seen();
    require(seen.size() == 4, "Bridge allowed unexpected routes");
    check_request(seen.front(), "POST", "/api/v1/admin/access", auth_token);
}

void framing() {
    const Fixture fixture;
    fixture.early_denial("/api/v1/admin/access", 400, {{"Content-Type", form_type}, {"Transfer-Encoding", "chunked"}}, "x=1");
    fixture.early_denial("/api/v1/admin/access", 400, {{"Content-Type", form_type}, {"Content-Length", "16385"}}, "x=1");
    fixture.expect("/api/v1/status", 400, "GET", {{"Content-Length", "2"}});
    require(fixture.upstream.seen().empty(), "Bridge forwarded a malformed request");
}

void upstream_response_type() {
    Fixture fixture;
    constexpr auto status = "/api/v1/status";
    for (const auto* headers : {"", "Content-Type: text/html\r\n", "Content-Type: application/jsonp\r\n",
            "Content-Type: application/json; charset=iso-8859-1\r\n",
            "Content-Type: application/json; charset=utf-8, text/plain\r\n",
            "Content-Type: application/json\r\ncontent-type: application/json\r\n"}) {
        fixture.upstream.set_response_headers(headers);
        const auto reply = fixture.request("GET", status);
        require(reply.status == 502 && reply.json() == Json{{"error", "unavailable"}},
                "Unexpected private response media type reached the panel");
    }

    const auto accepted = "cONTent-tYPE: Application/JSON ; charset = \"UTF-8\"\r\n";
    fixture.upstream.set_response_headers(accepted, 1024);
    const auto truncated = fixture.request("GET", status);
    require(truncated.status == 502 && truncated.json() == Json{{"error", "unavailable"}},
            "Truncated private reply reached the panel");

    fixture.upstream.set_response_headers(accepted, 65537);
    require(fixture.request("GET", status).status == 502, "Oversized private reply reached the panel");
    fixture.upstream.set_response_headers("", std::nullopt,
        "HTTP/1.1 103 Early Hints\r\nContent-Type: application/json\r\n\r\n");
    require(fixture.request("GET", status).status == 502, "Informational headers hid a missing final Content-Type");

    fixture.upstream.set_response_headers("Content-Type: text/plain\r\n");
    const auto authorization = fixture.request("GET", databases, {{digest, owner}});
    require(authorization.status == 503 && authorization.json() == Json{{"error", "maxminddb_unavailable"}},
            "MaxMind accepted an authorization response with the wrong media type");
    bool tls_denied = false;
    try { (void)dc24h::stage4::serving_tls("GET", fixture.paths.authority); }
    catch (const std::runtime_error&) { tls_denied = true; }
    require(tls_denied, "TLS service accepted a response with the wrong media type");

    fixture.upstream.set_response_headers(accepted, std::nullopt,
        "HTTP/1.1 103 Early Hints\r\nContent-Type: text/plain\r\n\r\n");
    require(fixture.request("GET", status).json().at("safe") == true, "Private response did not recover");
    require(fixture.request("GET", databases, {{digest, owner}}).status == 200, "MaxMind authorization did not recover");
}

void live_routes() {
    const Fixture fixture;
    const auto& [socket, token] = fixture.paths.live;
    write_private_file(token, live_token + '\n');
    const Upstream upstream(socket);
    for (const std::string probe : {"status", "users", "health", "ready"}) {
        fixture.expect("/api/v1/stage4/hub/" + probe, 200);
        check_request(upstream.seen().back(), "GET", "/api/v1/" + probe, live_token);
    }
    for (const auto& [suffix, body] : std::array{
        std::pair{"hublist/entry", std::string("action=add&slot=12&field=entry&value=")},
        std::pair{"hublist/limit", std::string("max_entries=12")},
        std::pair{"hub/language", "operation=hub.language.get&session_digest=" + owner},
        std::pair{"hub/share-limits", std::string("scope=global&min_share=0&max_share=4096")},
        std::pair{"hub/user-limits", std::string("scope=guest&max_users=10")}}) {
        const auto route = std::string("/api/v1/stage4/") + suffix;
        fixture.expect(route, 200, "POST", {{"Content-Type", form_type}}, body);
        check_request(upstream.seen().back(), "POST", route, live_token);
        fixture.expect(route, 404);
    }
    fixture.expect("/api/v1/stage4/hub/status", 404, "POST");
    fixture.expect("/api/v1/stage4/hub/restart", 404);
    require(::chmod(token.c_str(), 0644) == 0, "Cannot set unsafe fixture token mode");
    fixture.expect("/api/v1/stage4/hub/status", 503);
    fixture.expect("/api/v1/status", 200);
    check_request(fixture.upstream.seen().back(), "GET", "/api/v1/status", auth_token);
}

void peer_and_credentials() {
    const Fixture fixture(::geteuid() + 1);
    require(fixture.request("GET", "/api/v1/status").status == 0, "Bridge accepted an unexpected Unix peer");
    require(fixture.upstream.seen().empty(), "Wrong Unix peer reached upstream");
    const auto refused = [&] {
        try {
            (void)checked_hub_credentials(fixture.paths.authority, ::geteuid());
        } catch (const std::exception&) {
            return true;
        }
        return false;
    };
    require(::chmod(fixture.token_file.c_str(), 0644) == 0, "Cannot set unsafe fixture token mode");
    require(refused(), "Bridge accepted an exposed token");
    fs::remove(fixture.token_file);
    fs::create_symlink(fixture.paths.authority.socket, fixture.token_file);
    require(refused(), "Bridge followed a token symlink");
}

std::string archive(const std::string& edition, long long epoch, std::string_view inner = {}) {
    const TestDirectory directory("dc24h-maxmind-archive");
    const auto name = edition + "_20261204";
    fs::create_directory(directory.path / name);
    const auto member = name + '/' + (inner.empty() ? edition : std::string(inner)) + ".mmdb";
    write_private_file(directory.path / member, dc24h::test::fixture_database(edition, static_cast<std::uint64_t>(epoch)));
    const auto output = directory.path / "fixture.tar.gz";
    const auto result = capture({"/usr/bin/tar", "-czf", output.string(), "-C", directory.path.string(), member});
    require(result.status == 0, result.err);
    return read_file(output);
}

std::string mmdb_bundle(long long epoch, bool wrong_city = false) {
    std::string lengths;
    std::string body;
    for (const std::string edition : editions) {
        const auto contents = archive(edition, epoch, wrong_city && edition == editions[1] ? editions[2] : "");
        for (const auto offset : {24, 16, 8, 0}) {
            lengths += static_cast<char>((contents.size() >> offset) & 0xFF);
        }
        body += contents;
    }
    return lengths + body;
}

Reply Fixture::install(long long epoch, bool wrong_city, const std::string& who) const {
    return request("POST", databases, {{digest, who}, {"Content-Type", "application/octet-stream"}},
                   mmdb_bundle(epoch, wrong_city));
}

void manual_mmdb() {
    const Fixture fixture;
    const auto root = fixture.paths.live.token.parent_path() / "maxminddb";
    const auto status = [&] { return fixture.request("GET", databases, {{digest, staff}}); };
    const auto initial = status();
    require(initial.status == 200 && initial.json().at("databases") == Json::array() &&
            initial.json().at("automatic").at("state") == "disabled", "Unexpected empty MMDB status");
    fixture.expect(databases, 401, "GET", {{digest, denied}});
    constexpr long long first_epoch = 1796342400;
    constexpr long long second_epoch = 1796428800;
    require(fixture.install(first_epoch, false, staff).status == 403, "Staff installed MaxMind databases");
    write_private_file(root, "Unavailable MaxMind staging directory");
    const auto unavailable = fixture.request("POST", databases, {{digest, owner},
        {"Content-Type", "application/octet-stream"}, {"Content-Length", "16777216"}}, {}, true);
    require(unavailable.status == 503 && unavailable.json() == Json{{"error", "maxminddb_unavailable"}},
            "MaxMind upload did not receive the early storage refusal");
    require(fs::remove(root), "Cannot clear the unavailable MaxMind staging fixture");
    const auto installed = fixture.install(first_epoch);
    require(installed.status == 200, "First MMDB bundle failed");
    const auto entries = installed.json().at("databases");
    require(entries.size() == editions.size(), "Incomplete MMDB bundle");
    for (std::size_t i = 0; i < editions.size(); ++i) {
        require(entries[i].at("edition") == editions[i] && entries[i].at("build_epoch") == first_epoch,
                "Unexpected MMDB edition or build epoch");
    }
    const auto previous = fs::read_symlink(root / "current");
    const auto invalid = fixture.install(second_epoch, true);
    require(invalid.status == 400 && invalid.json() == Json{{"error", "invalid_city_archive"}},
            "Wrong MMDB edition accepted");
    const auto upload = mmdb_bundle(second_epoch);
    const auto truncated = fixture.request("POST", databases, {{digest, owner},
        {"Content-Type", "application/octet-stream"}, {"Content-Length", std::to_string(upload.size())}},
        std::string_view(upload).substr(0, upload.size() - 1));
    require(truncated.status == 400 && truncated.json() == Json{{"error", "invalid_archives"}},
            "The bridge did not reject an incomplete GeoLite2 upload");
    require(fs::read_symlink(root / "current") == previous && status().status == 200 &&
            status().json() == installed.json(), "Failed MMDB upload changed the active set");
    const auto updated = fixture.install(second_epoch);
    require(updated.status == 200, "Replacement MMDB bundle failed");
    const auto updated_entries = updated.json().at("databases");
    require(updated_entries.size() == editions.size(), "Incomplete replacement MMDB bundle");
    for (const auto& entry : updated_entries) {
        require(entry.at("build_epoch") == second_epoch, "Unexpected replacement epoch");
    }
    require(!fs::exists(root / previous) && status().status == 200 && status().json() == updated.json(),
            "MMDB set did not switch completely");
}

void fragmented_mmdb_upload() {
    using namespace dc24h::stage4::maxmind;
    const TestDirectory directory("dc24h-maxmind-fragments");
    const auto root = directory.path / "maxminddb";
    Databases catalog(root);
    const auto install = [&](std::string_view wire) {
        std::size_t offset = 0;
        const auto result = catalog.install([&](std::span<char> buffer) {
            const auto bytes = std::min({buffer.size(), wire.size() - offset, std::size_t{3}});
            std::copy_n(wire.data() + offset, bytes, buffer.data());
            offset += bytes;
            return bytes;
        }, wire.size(), [&] {
            require(offset == wire.size(), "GeoLite2 upload was authorized before its body ended");
        });
        require(offset == wire.size(), "GeoLite2 upload did not consume all fragments");
        return result;
    };
    require(install(mmdb_bundle(1796342400)).at("databases").size() == editions.size(),
            "Fragmented GeoLite2 upload failed");
    const auto current = fs::read_symlink(root / "current");
    bool rejected = false;
    try {
        (void)catalog.install([](std::span<char> buffer) { return buffer.size() + 1; }, frame_header_bytes + 1, [] {});
    } catch (const Error& error) {
        rejected = error.status == 400 && std::string_view(error.what()) == "invalid_archives";
    }
    require(rejected && fs::read_symlink(root / "current") == current,
            "Invalid upload read size disturbed the active catalog");
}

struct Download {
    std::string host;
    std::string method;
    std::string path;
    std::string authorization;
};

void automatic_mmdb() {
    using namespace dc24h::stage4::maxmind;
    const Fixture fixture;
    const auto root = fixture.paths.live.token.parent_path() / "maxminddb";
    const auto saved = root / "automatic.json";
    const std::string primary = "download.maxmind.com";
    const std::string storage = "mm-prod-geoip-databases.a2649acb697e2c09b632799562c076f2.r2.cloudflarestorage.com";
    std::map<std::string, long long> epochs;
    for (const auto* edition : editions) {
        epochs.emplace(edition, 1796428800);
    }
    auto modified = epochs;
    std::vector<Download> calls;
    bool bad_archive = false, foreign_redirect = false, disable_during_download = false;
    Databases reopened(root, [&](const std::string& address, const std::string& credentials, bool head,
                                 int output, std::chrono::seconds, std::size_t limit, const Check& check) -> DownloadReply {
        check();
        const auto slash = address.find('/', 8);
        const auto host = address.substr(8, slash - 8);
        const auto path = address.substr(slash, address.find('?') - slash);
        calls.push_back({host, head ? "HEAD" : "GET", path, credentials});
        if (host == primary) {
            constexpr std::string_view prefix = "/geoip/databases/";
            require(path.starts_with(prefix), "Unexpected MaxMind download path");
            const auto edition = path.substr(prefix.size(), path.rfind('/') - prefix.size());
            return {302, "https://" + (foreign_redirect ? "foreign.example.test" : storage) + '/' + edition + "?fixture", 0, 0};
        }
        require(host == storage && path.starts_with('/'), "Unexpected MaxMind storage host");
        const auto edition = path.substr(1);
        const auto epoch = epochs.at(edition);
        const auto stamp = modified.at(edition);
        if (head) {
            return {200, {}, stamp, 0};
        }
        if (disable_during_download) {
            require(fixture.configure("action=disable").status == 200, "Could not disable during download");
            check();
        }
        const auto body = bad_archive ? "invalid archive" : archive(edition, epoch);
        require(body.size() <= limit, "Fixture archive size limit exceeded");
        dc24h::operations::write_all(output, body);
        return {200, {}, stamp, body.size()};
    });
    constexpr std::string_view license = "Fixture_Only_mmk";
    const auto command = "action=save&account_id=42&license_key=" + std::string(license);
    require(fixture.configure(command, staff).status == 403, "Staff configured MaxMind downloads");
    require(fixture.configure("action=check").json().at("error") == "maxminddb_not_configured",
            "Unconfigured MaxMind download did not fail");
    require(fixture.configure("action=save&account_id=42&license_key=invalid+key").status == 400,
            "Invalid MaxMind credentials were accepted");
    const auto queued = fixture.configure(command);
    require(queued.status == 200 && queued.json().at("automatic").at("state") == "queued" && permissions(saved) == 0600,
            "MaxMind update was not queued securely");
    excludes(queued.body, license);

    const auto update = [&] { reopened.check_updates(); };
    const auto status = [&] { return reopened.status(); };
    update();
    const auto first = status();
    const auto& schedule = first.at("automatic");
    const auto next = schedule.at("next_check_at").get<long long>();
    require(schedule.at("result") == "updated" && next - schedule.at("last_checked_at").get<long long>() ==
            6 * 60 * 60, "Automatic MaxMind update did not persist its schedule");
    require(first.at("databases").size() == editions.size(), "Automatic installation did not install all editions");
    for (std::size_t i = 0; i < editions.size(); ++i) {
        require(first.at("databases").at(i).at("edition") == editions[i], "Unexpected automatically installed edition");
    }
    require(std::ranges::count(calls, std::string("GET"), &Download::method) == 6, "Unexpected first download count");
    for (const auto& call : calls) {
        require(call.host == primary ? call.authorization == "42:Fixture_Only_mmk" : call.authorization.empty(),
                "MaxMind Basic credentials crossed the storage boundary");
    }
    const auto previous = fs::read_symlink(root / "current");
    calls.clear();
    update();
    require(calls.empty(), "MaxMind checked ahead of its scheduled time");
    require(fixture.configure("action=check").status == 200, "Could not request an immediate update");
    update();
    require(!calls.empty() && std::ranges::all_of(calls, [](const auto& call) { return call.method == "HEAD"; }) &&
            status().at("automatic").at("result") == "up_to_date" && fs::read_symlink(root / "current") == previous,
            "MaxMind redownloaded an unchanged edition");

    calls.clear();
    auto& city_epoch = epochs.at(editions[1]);
    auto& city_modified = modified.at(editions[1]);
    city_epoch += 86400;
    city_modified += 86400;
    require(fixture.configure("action=check").status == 200, "Could not request an immediate update");
    update();
    std::vector<std::string> downloaded;
    for (const auto& call : calls) {
        if (call.host == storage && call.method == "GET") {
            downloaded.push_back(call.path);
        }
    }
    const auto updated = fs::read_symlink(root / "current");
    require(downloaded == std::vector<std::string>{"/GeoLite2-City"} && updated != previous &&
            status().at("databases").at(1).at("build_epoch") == epochs.at(editions[1]),
            "MaxMind did not download only the changed edition");

    city_epoch -= 86400;
    city_modified += 86400;
    fixture.configure("action=check");
    update();
    require(status().at("automatic").at("result") == "up_to_date" && fs::read_symlink(root / "current") == updated,
            "An older MaxMind build changed the active catalog");

    city_epoch += 2 * 86400;
    city_modified -= 3 * 86400;
    fixture.configure("action=check");
    update();
    require(status().at("automatic").at("result") == "updated" &&
            status().at("databases").at(1).at("build_epoch") == city_epoch,
            "An earlier HTTP date prevented installation of a newer MaxMind build");

    const auto repaired_cache = root / fs::read_symlink(root / "current") / "download-dates.json";
    write_private_file(repaired_cache, "{");
    fixture.configure("action=check");
    update();
    const auto recovered = fs::read_symlink(root / "current");
    require(status().at("automatic").at("result") == "updated" &&
            Json::parse(read_file(root / recovered / "download-dates.json")).at(editions[1]) == city_modified,
            "MaxMind failed to rebuild an unreadable HTTP date cache");

    bad_archive = true;
    city_epoch += 86400;
    city_modified += 86400;
    fixture.configure("action=check");
    update();
    require(status().at("automatic").at("result") == "invalid_database" && fs::read_symlink(root / "current") == recovered,
            "Invalid download replaced a working MMDB set");

    calls.clear();
    foreign_redirect = true;
    fixture.configure("action=check");
    update();
    require(!calls.empty() && std::ranges::all_of(calls, [&](const auto& call) { return call.host == primary; }) &&
            status().at("automatic").at("result") == "download_failed", "Foreign MaxMind redirect was followed");
    foreign_redirect = bad_archive = false;
    disable_during_download = true;
    fixture.configure("action=check");
    update();
    require(status().at("automatic").at("state") == "disabled" && fs::read_symlink(root / "current") == recovered &&
            !fs::exists(saved), "Disabling MaxMind did not cancel its pending update");
}
} // namespace

int main() {
    if (::geteuid() == 0) {
        const auto* runner = std::getenv("RUNNER_ENVIRONMENT");
        std::cerr << "The bridge rejects UID 0. Run the fixture with an unprivileged user.\n";
        return runner && std::string_view(runner) == "github-hosted" ? 1 : 77;
    }
    ::signal(SIGPIPE, SIG_IGN);
    try {
        tls_routes();
        allowlist();
        framing();
        upstream_response_type();
        manual_mmdb();
        fragmented_mmdb_upload();
        automatic_mmdb();
        live_routes();
        peer_and_credentials();
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
