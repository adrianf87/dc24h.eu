#include "script_test_support.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdlib>
#include <ctime>
#include <mutex>
#include <signal.h>
#include <poll.h>
#include <sstream>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {
using namespace script_test;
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
                    {
                        const std::lock_guard lock(mutex_);
                        requests_.push_back(std::move(request));
                    }
                    send_all(peer.get(), "HTTP/1.0 " + std::to_string(status) + " Fixture\r\nContent-Type: application/json\r\n"
                        "Content-Length: " + std::to_string(response.size()) + "\r\n\r\n" + response);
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
    Fixture()
        : bridge(module("stage4_webadmin_bridge")), maxmind(bridge.attr("maxmind")),
          upstream(make_socket_path("hub")), token_file(root.path / "hub/api.token"),
          bridge_socket(root.path / "bridge.sock"), patched_live_token(bridge, "LIVE_TOKEN", path(token_file)),
          server(open_bridge()), thread(start()) {}

    ~Fixture() {
        try {
            call(server.attr("shutdown"));
            call(thread.attr("join"), {10});
            call(server.attr("server_close"));
        } catch (const std::exception& error) {
            std::cerr << "Bridge fixture cleanup failed: " << error.what() << '\n';
        }
    }

    Reply request(const char* method, std::string_view target, Fields headers = {}, std::string_view body = {}) const {
        const auto connection = call(bridge.attr("HubConnection"), {bridge_socket.string()}, {{"timeout", 10}});
        try {
            call(connection.attr("request"), {method, target, body.empty() ? none() : bytes(body), dict(headers)});
            const auto response = call(connection.attr("getresponse"));
            return {static_cast<int>(integer(response.attr("status"))), call(response.attr("read")).str()};
        } catch (...) {
            call(connection.attr("close"));
            throw;
        }
    }

    void expect(std::string_view target, int status, const char* method = "GET",
                Fields headers = {}, std::string_view body = {}) const {
        require(request(method, target, headers, body).status == status, "Unexpected bridge status for " + std::string(target));
    }

    void early_denial(std::string_view target, int status, Fields headers, std::string_view body) const {
        try {
            expect(target, status, "POST", headers, body);
        } catch (const PythonError& error) {
            const std::string_view text = error.what();
            require(text.starts_with("BrokenPipeError:") || text.starts_with("ConnectionResetError:") ||
                    text.starts_with("RemoteDisconnected:"), text);
        }
    }

    Reply install(long long epoch, bool wrong_city = false, const std::string& who = owner) const;
    Reply configure(std::string_view body, const std::string& who = owner) const {
        return request("POST", automatic, {{digest, who}, {"Content-Type", form_type}}, body);
    }

    const TestDirectory root{"dc24h-stage4-bridge"};
    const Object bridge;
    const Object maxmind;
    const Upstream upstream;
    const fs::path token_file;
    const fs::path bridge_socket;
    const Patch patched_live_token;
    const Object server;

private:
    fs::path make_socket_path(const char* name) {
        const auto directory = root.path / name;
        fs::create_directory(directory);
        require(::chmod(directory.c_str(), 0700) == 0, "Cannot protect bridge fixture directory");
        return directory / "api.sock";
    }

    Object open_bridge() const {
        write_private_file(token_file, auth_token + '\n');
        const auto hub = path(root.path / "hub/api.sock");
        const auto uid = number(::geteuid());
        const auto token = call(bridge.attr("checked_hub_credentials"), {hub, path(token_file), uid});
        return call(bridge.attr("BridgeServer"), {path(bridge_socket), uid, hub, token});
    }

    Object start() const {
        const auto worker = call(module("threading").attr("Thread"), {},
            {{"target", server.attr("serve_forever")}, {"kwargs", dict({{"poll_interval", Object::take(PyFloat_FromDouble(0.02))}})},
             {"daemon", true}});
        call(worker.attr("start"));
        return worker;
    }

    const Object thread;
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

void live_routes() {
    const Fixture fixture;
    const auto live = fixture.root.path / "live";
    fs::create_directory(live);
    require(::chmod(live.c_str(), 0700) == 0, "Cannot protect live fixture directory");
    const auto socket = live / "hub.sock";
    const auto token = live / "api.token";
    write_private_file(token, live_token + '\n');
    const Upstream upstream(socket);
    const Patch redirect(fixture.bridge, "LIVE_SOCKET", path(socket));
    const Patch redirect_token(fixture.bridge, "LIVE_TOKEN", path(token));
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
    const Fixture fixture;
    fixture.server.set_attr("expected_uid", number(::geteuid() + 1));
    try {
        fixture.request("GET", "/api/v1/status");
        throw std::runtime_error("Bridge accepted an unexpected Unix peer");
    } catch (const PythonError& error) {
        const std::string_view text = error.what();
        require(text.starts_with("RemoteDisconnected:") || text.starts_with("ConnectionResetError:") ||
                text.starts_with("BrokenPipeError:"), text);
    }
    require(fixture.upstream.seen().empty(), "Wrong Unix peer reached upstream");
    const auto credentials = fixture.bridge.attr("checked_hub_credentials");
    const auto socket = fixture.root.path / "hub/api.sock";
    const auto check = [&] { call(credentials, {path(socket), path(fixture.token_file), number(::geteuid())}); };
    require(::chmod(fixture.token_file.c_str(), 0644) == 0, "Cannot set unsafe fixture token mode");
    rejects_with(check, "ValueError:");
    fs::remove(fixture.token_file);
    fs::create_symlink(socket, fixture.token_file);
    try {
        check();
        throw std::runtime_error("Bridge followed a token symlink");
    } catch (const PythonError& error) {
        const std::string_view text = error.what();
        require(text.starts_with("OSError:") || text.starts_with("ValueError:"), text);
    }
}

std::string archive(const std::string& edition, long long epoch, std::string_view inner = {}) {
    const TestDirectory directory("dc24h-maxmind-archive");
    const auto name = edition + "_20261204";
    fs::create_directory(directory.path / name);
    const auto member = name + '/' + (inner.empty() ? edition : std::string(inner)) + ".mmdb";
    write_private_file(directory.path / member, std::to_string(epoch));
    const auto output = directory.path / "fixture.tar.gz";
    const auto result = capture({"/usr/bin/tar", "-czf", output.string(), "-C", directory.path.string(), member});
    require(result.status == 0, result.err);
    return read_file(output);
}

Reply Fixture::install(long long epoch, bool wrong_city, const std::string& who) const {
    std::string lengths;
    std::string body;
    for (const std::string edition : editions) {
        const auto contents = archive(edition, epoch, wrong_city && edition == editions[1] ? editions[2] : "");
        for (const auto offset : {24, 16, 8, 0}) {
            lengths += static_cast<char>((contents.size() >> offset) & 0xFF);
        }
        body += contents;
    }
    return request("POST", databases, {{digest, who}, {"Content-Type", "application/octet-stream"}}, lengths + body);
}

Object mock_details() {
    return callback([](const Object& args, const Object&) {
        const auto fields = args.sequence();
        const auto file = fs::path(fields.at(0).str());
        require(permissions(file) == 0600, "MMDB fixture file permissions changed");
        const auto contents = read_file(file);
        return dict({{"edition", fields.at(1)}, {"build_epoch", number(std::stoll(contents))},
                     {"size", number(static_cast<long long>(contents.size()))}});
    });
}

void manual_mmdb() {
    const Fixture fixture;
    const Patch fake_database(fixture.maxmind, "maxmind_database_details", mock_details());
    const auto root = fixture.token_file.parent_path() / "maxminddb";
    const auto status = [&] { return fixture.request("GET", databases, {{digest, staff}}); };
    const auto initial = status();
    require(initial.status == 200 && initial.json().at("databases") == Json::array() &&
            initial.json().at("automatic").at("state") == "disabled", "Unexpected empty MMDB status");
    fixture.expect(databases, 401, "GET", {{digest, denied}});
    constexpr long long first_epoch = 1796342400;
    constexpr long long second_epoch = 1796428800;
    require(fixture.install(first_epoch, false, staff).status == 403, "Staff installed MaxMind databases");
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

struct Download {
    std::string host;
    std::string method;
    std::string path;
    std::string authorization;
};

std::string http_date(std::time_t epoch) {
    std::tm utc{};
    std::array<char, 64> date{};
    require(::gmtime_r(&epoch, &utc) && std::strftime(date.data(), date.size(), "%a, %d %b %Y %H:%M:%S GMT", &utc),
            "Cannot format MMDB fixture timestamp");
    return date.data();
}

void automatic_mmdb() {
    const Fixture fixture;
    const auto root = fs::path(fixture.server.attr("maxmind").attr("root").str());
    const auto saved = root / "automatic.json";
    const auto primary = fixture.maxmind.attr("DOWNLOAD_HOST").str();
    const auto storage = fixture.maxmind.attr("DOWNLOAD_STORAGE_HOST").str();
    std::map<std::string, long long> epochs;
    for (const auto* edition : editions) {
        epochs.emplace(edition, 1796428800);
    }
    std::vector<Download> calls;
    bool bad_archive = false, foreign_redirect = false, disable_during_download = false;
    const auto BytesIO = module("io").attr("BytesIO");
    const auto fake_https = callback([&](const Object& args, const Object&) {
        const auto host = args.sequence().front().str();
        auto request = std::make_shared<Download>();
        const auto receive = callback([&, host, request](const Object& parameters, const Object& fields) {
            const auto values = parameters.sequence();
            const auto target = values.at(1).str();
            const auto header = call(fields.item("headers").attr("get"), {"Authorization", ""}).str();
            *request = {host, values.at(0).str(), target.substr(0, target.find('?')), header};
            calls.push_back(*request);
            return none();
        });
        const auto reply = callback([&, host, request](const Object&, const Object&) {
            std::string body;
            auto headers = dict();
            int status = 200;
            if (host == primary) {
                constexpr std::string_view prefix = "/geoip/databases/";
                require(request->path.starts_with(prefix), "Unexpected MaxMind download path");
                const auto edition = request->path.substr(prefix.size(), request->path.rfind('/') - prefix.size());
                status = 302;
                headers.set("Location", "https://" + (foreign_redirect ? "foreign.example.test" : storage) + '/' + edition + "?fixture");
            } else {
                require(host == storage && request->path.starts_with('/'), "Unexpected MaxMind storage host");
                const auto edition = request->path.substr(1);
                const auto epoch = epochs.at(edition);
                headers.set("Last-Modified", http_date(static_cast<std::time_t>(epoch)));
                if (request->method == "GET") {
                    if (disable_during_download) {
                        require(fixture.configure("action=disable").status == 200, "Could not disable during download");
                    }
                    body = bad_archive ? "invalid archive" : archive(edition, epoch);
                }
            }
            const auto response = call(BytesIO, {bytes(body)});
            response.set_attr("status", status);
            response.set_attr("length", number(static_cast<long long>(body.size())));
            response.set_attr("getheader", headers.attr("get"));
            return response;
        });
        return response({{"request", receive}, {"getresponse", reply},
                         {"close", callback([](const Object&, const Object&) { return none(); })}});
    });
    const Patch fake_database(fixture.maxmind, "maxmind_database_details", mock_details());
    const Patch substitute_https(fixture.maxmind, "HTTPSConnection", fake_https);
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

    const auto reopened = call(fixture.maxmind.attr("MaxMindDatabases"), {path(root)});
    const auto update = [&] { call(reopened.attr("check_for_updates")); };
    const auto status = [&] { return Json::parse(call(module("json").attr("dumps"), {call(reopened.attr("status"))}).str()); };
    update();
    const auto first = status();
    const auto& schedule = first.at("automatic");
    const auto next = schedule.at("next_check_at").get<long long>();
    require(schedule.at("result") == "updated" && next - schedule.at("last_checked_at").get<long long>() ==
            integer(fixture.maxmind.attr("UPDATE_INTERVAL")), "Automatic MaxMind update did not persist its schedule");
    require(first.at("databases").size() == editions.size(), "Automatic installation did not install all editions");
    for (std::size_t i = 0; i < editions.size(); ++i) {
        require(first.at("databases").at(i).at("edition") == editions[i], "Unexpected automatically installed edition");
    }
    require(std::ranges::count(calls, std::string("GET"), &Download::method) == 6, "Unexpected first download count");
    for (const auto& call : calls) {
        require(call.host == primary ? call.authorization.starts_with("Basic ") : call.authorization.empty(),
                "MaxMind Basic credentials crossed the storage boundary");
    }
    const auto previous = fs::read_symlink(root / "current");
    calls.clear();
    update();
    require(calls.empty(), "MaxMind checked ahead of its scheduled time");
    {
        const Patch future(fixture.maxmind.attr("time"), "time", callback([next](const Object&, const Object&) {
            return number(next + 1);
        }));
        update();
    }
    require(!calls.empty() && std::ranges::all_of(calls, [](const auto& call) { return call.method == "HEAD"; }) &&
            status().at("automatic").at("result") == "up_to_date" && fs::read_symlink(root / "current") == previous,
            "MaxMind redownloaded an unchanged edition");

    calls.clear();
    epochs.at(editions[1]) += 86400;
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

    bad_archive = true;
    epochs.at(editions[1]) += 86400;
    fixture.configure("action=check");
    update();
    require(status().at("automatic").at("result") == "invalid_database" && fs::read_symlink(root / "current") == updated,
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
    require(status().at("automatic").at("state") == "disabled" && fs::read_symlink(root / "current") == updated &&
            !fs::exists(saved), "Disabling MaxMind did not cancel its pending update");
}
} // namespace

int main(int argc, char** argv) {
    if (::geteuid() == 0) {
        const auto* runner = std::getenv("RUNNER_ENVIRONMENT");
        std::cerr << "The bridge rejects UID 0. Run the fixture with an unprivileged user.\n";
        return runner && std::string_view(runner) == "github-hosted" ? 1 : 77;
    }
    ::signal(SIGPIPE, SIG_IGN);
    return run_installer_tests(argc, argv, [](const fs::path&, const char*) {
        tls_routes();
        allowlist();
        framing();
        manual_mmdb();
        automatic_mmdb();
        live_routes();
        peer_and_credentials();
    });
}
