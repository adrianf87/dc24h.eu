#include "adc_process_test_peer.hpp"
#include "api_support.hpp"
#include "dc24h/version.hpp"
#include "process_test_command.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <fstream>
#include <future>
#include <iostream>
#include <regex>
#include <sstream>
#include <system_error>
#include <thread>

#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

namespace {

using namespace process_test;
using Json = nlohmann::json;

constexpr auto network_config = "[network]\nlisten=127.0.0.1:0\n";
constexpr auto tls_config = "[network]\nadcs_listen=127.0.0.1:0\n"
                            "[tls]\ncertificate=certificate.pem\nprivate_key=private.pem\n";
constexpr auto health_route = "/api/v1/health";
constexpr auto status_route = "/api/v1/status";
constexpr auto name_route = "/api/v1/hub/name";
constexpr auto profile_route = "/api/v1/hub/profile";
constexpr auto hublist_route = "/api/v1/hublist";
constexpr auto users_route = "/api/v1/users";

struct Programs {
    std::string hub;
    std::string openssl;
    std::string self;
    std::string sudo;
    std::string setpriv;
};

void replace_once(std::string& value, std::string_view from, std::string_view to) {
    const auto position = value.find(from);
    require(position != value.npos, "Expected fixture configuration entry is missing");
    value.replace(position, from.size(), to);
}

void contains(std::string_view text, std::string_view value,
              std::source_location where = std::source_location::current()) {
    require(text.find(value) != text.npos, "Expected text was not present: " + std::string(value), where);
}

void excludes(std::string_view text, std::string_view value,
              std::source_location where = std::source_location::current()) {
    require(text.find(value) == text.npos, "Private or unexpected text was present", where);
}

std::string form_field(std::string_view field) {
    constexpr std::string_view alphanumeric = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~";
    constexpr auto digits = "0123456789ABCDEF";
    std::string encoded;
    for (const unsigned char byte : field) {
        if (alphanumeric.find(static_cast<char>(byte)) != alphanumeric.npos) {
            encoded += static_cast<char>(byte);
        } else if (byte == ' ') {
            encoded += '+';
        } else {
            encoded += '%';
            encoded += digits[byte >> 4];
            encoded += digits[byte & 15];
        }
    }
    return encoded;
}

std::string form(const Json& values) {
    std::string body;
    for (const auto& [key, value] : values.items()) {
        if (!body.empty()) {
            body += '&';
        }
        body += form_field(key) + '=' + form_field(value.get_ref<const std::string&>());
    }
    return body;
}

struct Request {
    std::string_view method = "GET";
    std::string_view target = status_route;
    bool auth = true;
    std::string_view headers{};
    std::string_view body{};
    bool fragmented = false;
    std::size_t limit = 12 * 1024;
};

class Fixture {
public:
    explicit Fixture(const Programs& programs, std::string_view extra = {}, bool tls = false)
        : programs_(programs), tls_(nullptr, SSL_CTX_free) {
        write_private_file(ini, network_config);
        api = enable_api(ini, folder);
        auto config = read_file(ini) + '\n' + std::string(extra);
        if (tls) {
            const auto cert = folder / "certificate.pem";
            create_loopback_certificate(programs.openssl, cert, folder / "private.pem", folder / "openssl.log");
            tls_ = trust_loopback_certificate(cert);
            config += tls_config;
        }
        write_private_file(ini, config);
    }

    void start(std::vector<std::string> arguments = {}, bool polish = false) {
        require(!child_, "Fixture hub already started");
        arguments.insert(arguments.begin(), {programs_.hub, "--config", ini.string()});
        child_ = std::make_unique<Child>(std::move(arguments), log);
        port = wait_hub_listener(*child_, log, polish ? "Sieć nasłuchuje na 127.0.0.1:" :
                                                       "Network listening on 127.0.0.1:");
        if (tls_) {
            tls_port_ = wait_hub_listener(*child_, log, "ADCS listening on 127.0.0.1:");
        }
    }

    std::string stop(int signal_number = SIGTERM) {
        child_->signal(signal_number, "API fixture hub");
        require(child_->wait(4s, "API fixture hub shutdown") == 0, "API fixture hub failed");
        child_.reset();
        return read_file(log);
    }

    void crash() {
        child_->signal(SIGKILL, "API fixture hub");
        require(child_->wait(4s, "API fixture hub termination") == 128 + SIGKILL, "Hub was not killed");
        child_.reset();
    }

    int cli(std::vector<std::string> arguments = {}) const {
        arguments.insert(arguments.begin(), {programs_.hub, "--config", ini.string()});
        Child child(std::move(arguments), cli_log);
        return child.wait(5s, "fixture hub CLI");
    }

    pid_t pid() const { return child_->pid(); }
    Fd connect() const { return connect_api(api.endpoint); }
    AdcPeer peer(bool encrypted = false) const {
        return AdcPeer(connect_ipv4_loopback(encrypted ? tls_port_ : port), encrypted ? &tls_ : nullptr);
    }

    std::string raw(std::string_view request, std::size_t limit = 12 * 1024, bool fragmented = false) const {
        const auto socket = connect();
        if (fragmented) {
            for (std::size_t i = 0; i < request.size(); ++i) {
                send_all(socket.get(), request.substr(i, 1));
            }
        } else {
            send_all(socket.get(), request);
        }
        return read_api_reply(socket, limit);
    }

    std::string request(const Request& request = {}) const {
        const auto token = request.auth ? std::string_view(api.token) : std::string_view{};
        auto message = api_request_head(request.method, request.target, token);
        message.append(request.headers).append("\r\n").append(request.body);
        return raw(message, request.limit, request.fragmented);
    }

    ApiResponse decode(std::string_view reply, unsigned code = 200, bool head = false,
                       std::source_location where = std::source_location::current()) const {
        auto result = parse_api_reply(reply);
        require(result.status == code, "Expected HTTP " + std::to_string(code) +
                ", got " + std::to_string(result.status), where);
        require(result.headers.at("connection") == "close" && result.headers.at("cache-control") == "no-store" &&
                result.headers.at("content-type") == "application/json; charset=utf-8" &&
                result.headers.at("x-content-type-options") == "nosniff", "Unexpected fixture API headers", where);
        require(result.body.size() == (head ? 0 : std::stoul(result.headers.at("content-length"))),
                "Incorrect API response length", where);
        return result;
    }

    Json get(std::string_view route = status_route, bool auth = true, unsigned code = 200,
             std::size_t limit = 12 * 1024, std::source_location where = std::source_location::current()) const {
        return Json::parse(decode(request({.target = route, .auth = auth, .limit = limit}), code, false, where).body);
    }

    Json post(std::string_view route, const Json& values, unsigned code = 200, bool auth = true,
              std::source_location where = std::source_location::current()) const {
        const auto body = form(values);
        const auto headers = "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: " +
                             std::to_string(body.size()) + "\r\n";
        return Json::parse(decode(request({"POST", route, auth, headers, body}), code, false, where).body);
    }

    Json status(std::string_view token = {}) const {
        return fetch_status(api.endpoint, token.empty() ? std::string_view(api.token) : token);
    }

    const TestDirectory directory{"dc24h-api"};
    const fs::path& folder = directory.path;
    const fs::path ini = folder / "hub.ini";
    const fs::path log = folder / "hub.log";
    const fs::path cli_log = folder / "cli.log";
    const fs::path token_file = folder / "admin.token";
    ApiCredentials api;
    unsigned port = 0;

private:
    const Programs& programs_;
    TlsContext tls_;
    unsigned tls_port_ = 0;
    std::unique_ptr<Child> child_;
};

void hub_name(const Programs& programs) {
    Fixture fx(programs, "[hub]\nname_file=hub-name.txt\n", true);
    const auto file = fx.folder / "hub-name.txt";
    write_private_file(file, "Polska\n");
    fx.start();
    auto peer = fx.peer();
    contains(peer.login("HubNameTester", 42, {.hub_name = "Polska"})[0], " NIPolska ");
    auto secure = fx.peer(true);
    contains(secure.login("SecureNameTester", 43, {.hub_name = "Polska"})[0], " NIPolska ");
    require(peer.line().starts_with("BINF " + secure.sid + ' '));
    require(fx.get(name_route) == Json{{"name", "Polska"}, {"editable", true}});
    fx.post(name_route, {{"name", "Europe"}}, 401, false);
    fx.post(name_route, {{"name", "Europe\nNowa linia"}}, 400);
    // A standalone combining acute accent is NFC. Following the I in NI it is not.
    fx.post(name_route, {{"name", "\u0301Polska"}}, 400);
    require(read_file(file) == "Polska\n");
    constexpr auto updated = "Europe Północ";
    constexpr auto inf = R"( NIEurope\sPółnoc )";
    require(fx.post(name_route, {{"name", updated}}) == Json{{"name", updated}, {"editable", true}});
    contains(peer.line(), inf);
    contains(secure.line(), inf);
    const auto server = fx.status().at("server");
    require(server.at("hub_name") == updated && server.at("name") == "dc24h.eu" &&
            server.at("version") == dc24h::version);
    require(read_file(file) == std::string(updated) + '\n');
    fx.stop();
    fx.start();
    auto restarted = fx.peer();
    contains(restarted.login("NewNameTester", 44, {.hub_name = updated})[0], inf);
}

void hub_profile(const Programs& programs) {
    Fixture fx(programs, "[hub]\nprofile_file=hub-profile.ini\n");
    const auto file = fx.folder / "hub-profile.ini";
    write_private_file(file, "name=Polska\ndescription=Direct Connect Polska\ntopic=Rozmowy\n");
    fx.start();
    auto peer = fx.peer();
    const auto initial_frames = peer.login("ProfileTester", 45, {.hub_name = "Polska"});
    contains(initial_frames[0], R"(DEDirect\sConnect\sPolska)");
    contains(initial_frames[1], "NIdc24h.eu");
    require(peer.line() == R"(IMSG Topic:\sRozmowy)");
    const Json defaults{{"bot_nickname", "dc24h.eu"}, {"bot_description", "Hub command bot"},
                        {"send_user_info", 0}, {"editable", true}};
    auto expected = defaults;
    expected.update(Json{{"name", "Polska"}, {"description", "Direct Connect Polska"}, {"topic", "Rozmowy"}});
    require(fx.get(profile_route) == expected);
    fx.post(profile_route, {{"name", "Polska"}, {"description", "Zażółć\ntest"}, {"topic", "Środa"}}, 400);
    fx.post(profile_route, {{"name", "Polska"}, {"description", "\u0301Opis"}, {"topic", "Środa"}}, 400);
    fx.post(profile_route, {{"name", "Polska"}, {"description", "Opis"}, {"topic", "Środa"},
        {"bot_nickname", "\u0301Pomoc"}, {"bot_description", "Pomoc huba"}}, 400);
    fx.post(profile_route, {{"name", "Polska"}, {"description", "Opis"}, {"topic", "Środa"},
        {"bot_nickname", "Pomoc"}, {"bot_description", "\u0301Pomoc huba"}}, 400);
    std::string long_topic;
    for (int i = 0; i < 129; ++i) {
        long_topic += "ę";
    }
    fx.post(profile_route, {{"name", "Polska"}, {"description", "Opis"}, {"topic", long_topic}}, 400);
    require(fx.get(profile_route) == expected);
    Json saved{{"name", "Polska"}, {"description", "Polska Północ"}, {"topic", "Środowe rozmowy"}};
    expected.update(saved);
    require(fx.post(profile_route, saved) == expected);
    contains(peer.line(), R"( DEPolska\sPółnoc)");
    require(peer.line() == R"(IMSG Topic:\sŚrodowe\srozmowy)");

    saved["bot_nickname"] = "ProfileTester";
    fx.post(profile_route, saved, 400);
    saved.update(Json{{"bot_nickname", "Invalid Bot"}, {"bot_description", "Help"}});
    fx.post(profile_route, saved, 400);
    saved.update(Json{{"bot_nickname", "ProfileTester"}, {"bot_description", "Pomoc huba"}});
    expected.update(saved);
    require(fx.post(profile_route, saved) == expected);
    const auto bot_prefix = "BINF " + peer.bot_sid() + ' ';
    require(peer.line() == bot_prefix + R"(DEPomoc\shuba)");
    const auto rename = "BINF " + peer.sid + " NIProfileRenamed";
    peer.send(rename);
    require(peer.line() == rename);
    require(peer.line() == bot_prefix + "NIProfileTester");
    peer.send("BMSG " + peer.sid + " !help");
    contains(peer.bot_reply(), R"(!help\s[command])");

    const auto server = fx.status().at("server");
    require(server.at("hub_description") == saved.at("description") &&
            server.at("hub_topic") == saved.at("topic") && server.at("bot_nickname") == saved.at("bot_nickname") &&
            server.at("bot_description") == saved.at("bot_description") && server.at("hub_profile_editable") == true);
    require(fx.post(name_route, {{"name", "Europe"}}) == Json{{"name", "Europe"}, {"editable", true}});
    contains(peer.line(), " NIEurope ");
    fx.stop();
    fx.start();

    auto restarted = fx.peer();
    const auto frames = restarted.login("ProfileReload", 46, {.hub_name = "Europe"});
    contains(frames[0], R"( DEPolska\sPółnoc)");
    contains(frames[1], "NIProfileTester");
    require(restarted.line() == R"(IMSG Topic:\sŚrodowe\srozmowy)");
    saved.update(Json{{"name", "Europe"}, {"topic", ""}});
    require(fx.post(profile_route, saved).at("topic") == "");
    require(restarted.line() == R"(IMSG Topic\scleared.)");
    const auto content = read_file(file);
    contains(content, "\ntopic=\nbot_nickname=ProfileTester\nbot_description=Pomoc huba\n");
    excludes(content, "send_user_info=");
}

void static_profile(const Programs& programs) {
    Fixture fx(programs, "[hub]\nname=Europe\ndescription=European hub\ntopic=Music\nsend_user_info=1\n");
    fx.start();
    require(fx.get(profile_route) == Json{{"name", "Europe"}, {"description", "European hub"}, {"topic", "Music"},
        {"bot_nickname", "dc24h.eu"}, {"bot_description", "Hub command bot"}, {"send_user_info", 1}, {"editable", false}});
}

void login_notice(const Programs& programs) {
    Fixture fx(programs, "[hub]\nprofile_file=hub-profile.ini\n", true);
    constexpr auto name = "Notice Hub";
    write_private_file(fx.folder / "hub-profile.ini", "name=Notice Hub\ndescription=Direct Connect\ntopic=\n");
    fx.start();
    const auto save = [&](const char* flag = nullptr, unsigned code = 200) {
        Json fields = {{"name", name}, {"description", "Direct Connect"}, {"topic", ""}};
        if (flag != nullptr) {
            fields["send_user_info"] = flag;
        }
        return fx.post(profile_route, fields, code);
    };
    const auto help = [](AdcPeer& peer) {
        peer.send("BMSG " + peer.sid + " !help");
        contains(peer.bot_reply(), R"(!help\s[command])");
    };
    const auto notice = [](AdcPeer& peer, std::string_view nick, std::string_view flags) {
        const auto expected = R"(Your\sconnection\sdetails:\n\n[~]\sUsername:\s)" + std::string(nick) +
            R"(\n[~]\sIP:\s127.0.0.1\n[~]\sCountry:\sNo\sdata\n[~]\sCity:\sNo\sdata\n)" + std::string(flags);
        require(peer.bot_reply() == expected, "Unexpected private ADC connection notice");
    };
    auto watcher = fx.peer();
    watcher.login("Watcher", 47, {.hub_name = name});
    help(watcher);
    require(fx.status().at("server").at("hub_send_user_info") == 0);
    save("2", 400);
    require(save("1").at("send_user_info") == 1);
    require(save().at("send_user_info") == 1);
    auto plain = fx.peer();
    plain.handshake();
    plain.send(plain.identity("NoticeADC", adc_identity(48)) + " SUADCS,NATT");
    plain.read_roster();
    plain.read_welcome("NoticeADC", name);
    notice(plain, "NoticeADC", R"([~]\sHub\sTLS:\sNo\n[~]\sClient\sTLS:\sYes\n[~]\sClient\sNAT:\sYes)");
    help(plain);
    require(watcher.line().starts_with("BINF " + plain.sid));
    help(watcher);

    fx.stop();
    fx.start();
    auto secure = fx.peer(true);
    require(secure.tls_version() == TLS1_3_VERSION);
    secure.login("NoticeADCS", 49, {.hub_name = name});
    notice(secure, "NoticeADCS", R"([~]\sHub\sTLS:\s1.3\n[~]\sClient\sTLS:\sNo\n[~]\sClient\sNAT:\sNo)");
    require(save("0").at("send_user_info") == 0);
    auto disabled = fx.peer();
    disabled.login("NoticeDisabled", 50, {.hub_name = name});
    help(disabled);
}

void share_limits(const Programs& programs) {
    Fixture fx(programs, "[hub]\nprofile_file=hub-profile.ini\n[users]\nmin_share=512MiB\n");
    write_private_file(fx.folder / "hub-profile.ini", "name=Share Hub\ndescription=Direct Connect\ntopic=\n");
    fx.start();
    constexpr auto route = "/api/v1/hub/share-limits";
    const auto save = [&](const char* scope, const char* min, const char* max, unsigned code = 200, bool auth = true) {
        return fx.post(route, {{"scope", scope}, {"min_share", min}, {"max_share", max}}, code, auth);
    };
    const auto threshold = [](std::uint64_t min, std::uint64_t max) {
        return Json{{"min_share", std::to_string(min)}, {"max_share", std::to_string(max)}};
    };
    const auto initial = fx.get(route);
    require(initial.at("editable") == true && initial.at("limits").at("global") == threshold(512ULL << 20, 0));
    save("global", "0", "1GiB", 401, false);
    save("global", "0", "64GiB");
    const auto roles = save("administrator", "2 GiB", "128GiB").at("limits");
    require(roles.at("global") == threshold(0, 64ULL << 30) &&
            roles.at("administrator") == threshold(2ULL << 30, 128ULL << 30) &&
            roles.at("guest") == threshold(0, 0));
    require(save("guest", "65GiB", "0", 400).at("error") == "invalid_share_limits");
    save("unknown", "0", "0", 400);
    fx.post(profile_route, {{"name", "Saved Hub"}, {"description", ""}, {"topic", ""},
                           {"bot_nickname", "ShareBot"}, {"bot_description", "Help"}});
    require(fx.status().at("server").at("share_limits") == roles);
    fx.stop();
    fx.start();
    require(fx.get(route) == Json{{"limits", roles}, {"editable", true}});
}

void user_limits(const Programs& programs) {
    Fixture fx(programs, "[hub]\nprofile_file=hub-profile.ini\n[users]\nmax_sessions=5\nmax_users=4\nmax_users_0=1\n");
    const auto profile = fx.folder / "hub-profile.ini";
    write_private_file(profile, "name=Limits Hub\ndescription=Direct Connect\ntopic=\n");
    fx.start();
    constexpr auto route = "/api/v1/hub/user-limits";
    const auto save = [&](const char* scope, const char* limit, unsigned code = 200, bool auth = true) {
        return fx.post(route, {{"scope", scope}, {"max_users", limit}}, code, auth);
    };
    const auto check = [](const Json& limits, int global, int guest) {
        require(limits.at("global") == global && limits.at("guest") == guest);
    };
    const auto slots = [](int maximum, int reserved, int available) {
        return Json{{"maximum", maximum}, {"reserved", reserved}, {"available", available}};
    };
    const auto capacity = [&](int maximum, int reserved, std::string_view revision) {
        const auto deadline = std::chrono::steady_clock::now() + 3s;
        for (;;) {
            const auto status = fx.status();
            const auto sample = status.find("user_capacity");
            if (sample != status.end() && sample->at("applied_revision") == revision &&
                sample->at("global") == slots(maximum, reserved, std::max(0, maximum - reserved))) {
                return *sample;
            }
            require(std::chrono::steady_clock::now() < deadline, "User capacity did not reflect the live reservations");
            std::this_thread::sleep_for(20ms);
        }
    };
    const auto initial = fx.get(route);
    check(initial.at("limits"), 4, 1);
    require(initial.at("overrides") == Json::object());
    require(initial.at("revision") == "0");
    check(initial.at("configuration").at("defaults"), 4, 1);
    require(initial.at("configuration").at("global_cli_ceiling") == false);
    require(capacity(4, 0, "0").at("roles").at("guest") == slots(1, 0, 1));
    save("global", "5", 401, false);
    save("global", "default", 401, false);
    save("global", "0", 400);
    save("owner", "65536", 400);
    save("guest", "defaults", 400);
    const auto saved = fx.post(route, {{"scope", "guest"}, {"max_users", "3"}, {"expected_override", "default"}});
    check(saved.at("limits"), 4, 3);
    require(saved.at("overrides") == Json{{"guest", 3}});
    require(saved.at("revision") == "1" && save("guest", "3").at("revision") == "1");
    const auto conflicted = fx.post(route, {{"scope", "guest"}, {"max_users", "2"}, {"expected_override", "default"}}, 409);
    require(conflicted.at("error") == "stale" && fx.get(route) == saved);
    fx.post(route, {{"scope", "global"}, {"max_users", "3"}, {"expected_override", "0"}}, 400);
    const auto status = fx.status().at("server");
    require(status.at("user_limits") == saved.at("limits") && status.at("user_limit_overrides") == saved.at("overrides") &&
        status.at("user_limit_revision") == saved.at("revision"));
    auto other_write = std::async(std::launch::async, [&] { return save("owner", "2"); });
    const auto guest_write = save("guest", "2");
    const auto owner_write = other_write.get();
    require(guest_write.at("overrides").at("guest") == 2 && owner_write.at("overrides").at("owner") == 2);
    const auto latest = fx.get(route);
    require(latest.at("revision") == "3" && latest.at("overrides") == Json{{"guest", 2}, {"owner", 2}} &&
        ((owner_write.at("revision") == "2" && guest_write.at("revision") == "3") ||
         (owner_write.at("revision") == "3" && guest_write.at("revision") == "2")));
    save("owner", "default");
    require(save("guest", "3").at("revision") == "5");
    {
        auto first = fx.peer();
        auto second = fx.peer();
        first.login("QuotaOne", 44, {.hub_name = "Limits Hub"});
        second.login("QuotaTwo", 45, {.hub_name = "Limits Hub"});
        const auto occupied = capacity(4, 2, "5");
        require(occupied.at("sessions") == slots(5, 2, 3));
        require(occupied.at("roles").at("guest") == slots(3, 2, 1));
        require(occupied.at("roles").at("owner") == slots(4, 0, 2));
        const auto lowered = save("global", "1");
        require(lowered.at("revision") == "6");
        require(capacity(1, 2, "6").at("roles").at("guest") == slots(1, 2, 0));
        const auto reset = save("global", "default");
        check(reset.at("limits"), 4, 3);
        require(reset.at("overrides") == Json{{"guest", 3}});
        require(reset.at("revision") == "7");
        require(capacity(4, 2, "7").at("roles").at("guest") == slots(3, 2, 1));
    }
    fx.stop();

    auto config = read_file(fx.ini);
    replace_once(config, "max_users=4", "max_users=6");
    write_private_file(fx.ini, config);
    fx.start();
    check(fx.get(route).at("limits"), 6, 3);
    require(capacity(5, 0, "0").at("sessions") == slots(5, 0, 5));
    save("global", "2");
    require(save("guest", "0").at("overrides") == Json{{"global", 2}, {"guest", 0}});
    fx.stop();

    fx.start({"--max-users", "3"});
    const auto with_cli = fx.get(route);
    check(with_cli.at("limits"), 2, 0);
    check(with_cli.at("configuration").at("defaults"), 3, 1);
    require(with_cli.at("configuration").at("global_cli_ceiling") == true);
    const auto lowered = save("global", "7");
    check(lowered.at("limits"), 3, 0);
    require(lowered.at("overrides") == Json{{"global", 7}, {"guest", 0}});
    check(save("global", "default").at("limits"), 3, 0);
    const auto reset = save("guest", "default");
    check(reset.at("limits"), 3, 1);
    require(reset.at("overrides") == Json::object());
    excludes(read_file(profile), "users.max_users");
    fx.stop();

    fx.start();
    check(fx.get(route).at("limits"), 6, 1);
}

void hublist_settings(const Programs& programs) {
    Fixture fx(programs, "[hub]\nname=Europe\ndescription=Direct Connect Europa\n"
                         "[hublist]\nsettings_file=hublist.ini\n"
                         "[users]\nmax_users=32\nmin_share=1024\nmax_share=2048\n", true);
    const auto settings = fx.folder / "hublist.ini";
    write_private_file(settings, "[hublist]\nenabled=off\n");
    fx.start();
    auto peer = fx.peer();
    peer.login("PublicShare", 54, {.hub_name = "Europe", .share = 1024});
    const auto update = "BINF " + peer.sid + " SF27";
    peer.send(update);
    require(peer.line() == update);
    const auto initial = fx.get(hublist_route);
    require(initial.at("enabled") == false && initial.at("editable") == true);
    fx.get(hublist_route, false, 401);

    const auto destination = bind_ipv4_loopback();
    require(::listen(destination.get(), 4) == 0, "Cannot listen on fixture registration port");
    const auto target = "http://127.0.0.1:" + std::to_string(ipv4_socket_port(destination)) + "/register";
    const auto no_registration = [&] {
        pollfd ready{destination.get(), POLLIN, 0};
        require(::poll(&ready, 1, 200) == 0, "Disabled registration reached the loopback destination");
    };
    const Json values = {{"enabled", "on"}, {"ping_enabled", "on"}, {"register_on_startup", "on"},
        {"registration_interval", "0"}, {"targets", target}, {"address", "adcs://hub.example.test:1512"},
        {"website", "https://hub.example.test"}, {"network", "Europe Network"}, {"owner", "Public Owner"},
        {"published", "website network software users total_share total_files minimum_share maximum_share maximum_users uptime minimum_slots"}};
    const auto save = [&](const Json& changes = Json::object(), unsigned code = 200) {
        auto body = values;
        body.update(changes);
        return fx.post(hublist_route, body, code);
    };
    save({{"targets", "https://owner:secret@hub.example.test/register"}}, 400);
    save({{"network", "\u0301Europe Network"}}, 400);
    save({{"owner", "\u0300Public Owner"}}, 400);
    require(read_file(settings) == "[hublist]\nenabled=off\n");
    require(save().at("registration").is_null());
    no_registration();

    for (const bool encrypted : {false, true}) {
        auto probe = fx.peer(encrypted);
        probe.send("HSUP ADBASE ADTIGR ADPING");
        require(probe.line() == "ISUP ADBASE ADTIGR ADPING");
        const auto sid = probe.line();
        require(std::regex_match(sid, std::regex("ISID [A-Z2-7]{4}")));
        probe.sid = sid.substr(5);
        std::istringstream wire(probe.line());
        std::string part;
        wire >> part;
        require(part == "IINF");
        std::map<std::string, std::string> fields;
        while (wire >> part) {
            fields.emplace(part.substr(0, 2), part.substr(2));
        }
        const std::map<std::string, std::string> expected{
            {"NI", "Europe"}, {"DE", R"(Direct\sConnect\sEuropa)"}, {"AP", "dc24h.eu"},
            {"HH", "adcs://hub.example.test:1512"}, {"WS", "https://hub.example.test"},
            {"NE", R"(Europe\sNetwork)"}, {"UC", "1"}, {"SS", "1024"}, {"SF", "27"},
            {"MC", "32"}, {"MS", "1024"}, {"XS", "2048"},
        };
        for (const auto& [key, value] : expected) {
            require(fields.at(key) == value, "Incorrect ADPING field " + key);
        }
        require(std::regex_match(fields.at("UP"), std::regex("[0-9]+")) &&
                !fields.contains("VE") && !fields.contains("OW") && !fields.contains("ML"));
        require(fx.status().at("users").at("online") == 1);
        if (encrypted) {
            probe.send(probe.identity("ListingGuest", adc_identity(55)) + " SS1024");
            require(probe.line().starts_with("BINF " + peer.sid + ' '));
            require(probe.line().starts_with("BINF " + peer.bot_sid() + ' '));
            require(probe.line().starts_with("BINF " + probe.sid + ' '));
            probe.read_welcome("ListingGuest", "Europe");
            require(peer.line().starts_with("BINF " + probe.sid + ' '));
        }
    }

    save({{"registration_interval", "60"}});
    Json current;
    for (int attempts = 0; attempts < 40; ++attempts) {
        current = fx.get(hublist_route).at("registration");
        if (!current.is_null()) {
            break;
        }
        std::this_thread::sleep_for(50ms);
    }
    require(!current.is_null() && current.at("attempts") ==
            Json::array({{{"target", target}, {"outcome", "unavailable"}}}));
    no_registration();
    save({{"registration_interval", "0"}, {"ping_enabled", "off"}});
    fx.stop();
    fx.start();
    const auto persisted = fx.get(hublist_route);
    require(persisted.at("registration_interval") == 0 && persisted.at("ping_enabled") == false);
    auto normal = fx.peer();
    normal.login("NormalGuest", 56, {.hub_name = "Europe", .share = 1024});
}

void numbered_hublist(const Programs& programs) {
    Fixture fx(programs, "[hublist]\nsettings_file=hublist.ini\n");
    constexpr auto original = "https://registry.example.test/register";
    write_private_file(fx.folder / "hublist.ini", std::string("[hublist]\nenabled=off\ntargets=") + original + '\n');
    fx.start();
    const auto edit = [&](unsigned slot, const char* action = "add", const char* field = "entry",
                          const std::string& value = "", unsigned code = 200, bool auth = true) {
        return fx.post("/api/v1/hublist/entry",
            {{"action", action}, {"slot", std::to_string(slot)}, {"field", field}, {"value", value}}, code, auth);
    };
    const auto resize = [&](unsigned limit, unsigned code = 200, bool auth = true) {
        return fx.post("/api/v1/hublist/limit", {{"max_entries", std::to_string(limit)}}, code, auth);
    };
    const auto entry = [](std::string_view address, const Json& port = nullptr, const Json& target = nullptr) {
        return Json{{"address", address}, {"port", port}, {"target", target}};
    };
    const auto extended = [](Json entries, std::size_t count) {
        for (std::size_t i = 0; i < count; ++i) {
            entries.push_back(nullptr);
        }
        return entries;
    };
    const auto initial = fx.get(hublist_route);
    require(initial.at("max_entries") == 5 && initial.at("targets") == Json::array({original}) &&
            initial.at("entries") == extended(Json::array({entry(original, 443, original)}), 4));
    edit(1, "add", "entry", "", 401, false);
    edit(6, "add", "entry", "", 400);
    edit(2, "add", "port", "65536", 400);
    edit(2, "add", "address", "https://registry.example.test:443", 400);

    Json saved;
    for (unsigned slot = 2; slot <= 5; ++slot) {
        const auto created = edit(slot);
        require(created.at("entries").at(slot - 1) == entry(""));
        edit(slot, "add", "port", std::to_string(2500 + slot));
        saved = edit(slot, "add", "address", "list" + std::to_string(slot) + ".example.test");
        require(saved.at("targets").size() == slot);
    }
    require(saved.at("targets").back() == "adc://list5.example.test:2505");
    edit(5, "del", "address", "other.example.test", 409);
    require(fx.get(hublist_route).at("entries") == saved.at("entries"));
    edit(1, "del");
    const auto incomplete = edit(5, "del", "port", "2505");
    require(incomplete.at("entries").at(0).is_null() &&
            incomplete.at("entries").at(4) == entry("list5.example.test"));
    const auto& targets = saved.at("targets");
    const auto remaining = Json(std::vector<Json>(targets.begin() + 1, targets.begin() + 4));
    require(incomplete.at("targets") == remaining);

    fx.stop();
    fx.start();
    const auto restarted = fx.get(hublist_route);
    require(restarted.at("entries") == incomplete.at("entries") && restarted.at("targets") == remaining);
    resize(12, 401, false);
    resize(0, 400);
    resize(51, 400);
    auto expanded = resize(15);
    require(expanded.at("max_entries") == 15 &&
            expanded.at("entries") == extended(incomplete.at("entries"), 10));
    for (unsigned slot = 10; slot <= 15; ++slot) {
        edit(slot, "add", "port", "2501");
        const auto address = "https://registry" + std::to_string(slot) + ".example.test/" + std::string(180, 'a');
        expanded = edit(slot, "add", "address", address);
        require(expanded.at("entries").at(slot - 1).at("port") == 2501);
    }
    std::size_t joined_size = expanded.at("targets").size() - 1;
    for (const auto& target : expanded.at("targets")) {
        joined_size += target.get_ref<const std::string&>().size();
    }
    require(joined_size > 1024);
    require(resize(7, 409) == Json{{"error", "hublist_limit_in_use"}});
    require(fx.get(hublist_route).at("entries") == expanded.at("entries"));
    fx.stop();
    fx.start();
    require(fx.get(hublist_route).at("entries") == expanded.at("entries"));
    for (unsigned slot = 10; slot <= 15; ++slot) {
        edit(slot, "del");
    }
    const auto reduced = resize(7);
    require(reduced.at("max_entries") == 7 && reduced.at("entries") == extended(incomplete.at("entries"), 2));
    edit(8, "add", "entry", "", 400);
    require(edit(7).at("entries").at(6) == entry(""));
}

void full_hublist(const Programs& programs) {
    Fixture fx(programs, "[hublist]\nsettings_file=hublist.ini\n");
    std::string settings = "[hublist]\nenabled=off\nmax_entries=50\n[hublist.entries]\n";
    for (int slot = 1; slot <= 50; ++slot) {
        const auto prefix = "https://registry" + std::to_string(slot) + ".example.test/";
        settings += std::to_string(slot) + " = " + prefix + std::string(256 - prefix.size() - 5, 'x') + " 2501\n";
    }
    write_private_file(fx.folder / "hublist.ini", settings);
    fx.start();
    auto snapshot = fx.get(hublist_route, true, 200, 65536);
    require(snapshot.at("entries").size() == 50 && snapshot.at("targets").size() == 50);
    Json attempts = Json::array();
    for (const auto& target : snapshot.at("targets")) {
        require(target.get_ref<const std::string&>().size() == 256);
        attempts.push_back({{"target", target}, {"outcome", "protocol_error"}});
    }
    snapshot["registration"] = {{"attempted_at", 1}, {"attempts", attempts}};
    require(snapshot.dump().size() < 65536);
}

void expect_keys(const Json& value, std::initializer_list<const char*> keys) {
    require(value.is_object() && value.size() == keys.size(), "Unexpected JSON field count");
    for (const auto* key : keys) {
        require(value.contains(key), "Missing JSON field " + std::string(key));
    }
}

void counters(const Programs& programs) {
    Fixture fx(programs);
    fx.start({"--log-connections", "on"});
    constexpr auto private_route = "/private-route";
    require(fs::status(fx.api.endpoint).permissions() == (fs::perms::owner_read | fs::perms::owner_write));
    const auto unauthenticated = fx.decode(fx.request({.auth = false}), 401);
    require(unauthenticated.headers.contains("www-authenticate") &&
            Json::parse(unauthenticated.body) == Json{{"error", "unauthorized"}});
    const auto wrong_token = "Authorization: Bearer " + std::string(64, '0') + "\r\n";
    fx.decode(fx.request({.auth = false, .headers = wrong_token}), 401);
    fx.decode(fx.request({.method = "POST", .target = private_route, .auth = false}), 401);
    fx.get(private_route, true, 404);
    require(fx.decode(fx.request({.method = "POST"}), 405).headers.at("allow") == "GET");
    fx.decode(fx.request({.method = "HEAD"}), 405, true);
    require(Json::parse(fx.decode(fx.request({.target = health_route, .fragmented = true})).body) ==
            Json{{"status", "ok"}});

    constexpr auto ready = "/api/v1/ready";
    const auto deadline = std::chrono::steady_clock::now() + 3s;
    for (;;) {
        const auto reply = fx.request({.target = ready});
        if (!reply.starts_with("HTTP/1.1 503 ") || std::chrono::steady_clock::now() >= deadline) {
            require(Json::parse(fx.decode(reply).body) == Json{{"status", "ready"}});
            break;
        }
        std::this_thread::sleep_for(10ms);
    }
    fx.get(ready, false, 401);
    fx.decode(fx.request({.method = "POST", .target = ready}), 405);

    // The status polls below can already have established a CPU observation window.
    const auto initial_monitoring = fx.status().at("monitoring");
    require(initial_monitoring.at("available") == true && initial_monitoring.at("cpu_window_ms") == "0" &&
            initial_monitoring.at("cpu_delta_ms") == "0", "Initial CPU sample should start an observation window");
    {
        auto peer = fx.peer();
        peer.send("HSUP ADBASE ADTIGR");
        require(::shutdown(peer.socket(), SHUT_WR) == 0);
        peer.drain_until_closed();
    }
    require(fx.get(users_route) == Json{{"schema", 1}, {"truncated", false}, {"users", Json::array()}});
    // The peer can observe EOF before the reactor publishes the completed turn.
    Json snapshot;
    process_test::wait_for([&] {
        snapshot = fx.status();
        return snapshot.at("network").at("closed_connections").get<std::uint64_t>() >= 1;
    }, 3s, "Status did not publish the closed ADC connection");
    require(snapshot.at("api_version") == "v1" && snapshot.at("observation").at("schema") == 1);
    const auto& observed = snapshot.at("observation").at("observed_unix_ms");
    const auto& age = snapshot.at("observation_age_ms");
    const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    require(observed.is_number_integer() && std::abs(observed.get<std::int64_t>() - now) < 10000);
    require(age.is_number_unsigned());
    const auto& server = snapshot.at("server");
    require(server.at("name") == "dc24h.eu" && server.at("product_id") == "dc24h" &&
            server.at("version") == dc24h::version && server.at("core_running") == true);
    const auto instance_id = server.at("instance_id").get<std::string>();
    require(std::regex_match(instance_id, std::regex("[0-9a-f]{32}")), "Invalid hub instance ID");
    const auto& board = snapshot.at("dashboard");
    require(board.at("schema") == 1 && board.at("core_running") == true &&
            board.at("database_enabled") == false && board.at("adc_frames") == "1");
    const auto& network = snapshot.at("network");
    const auto& search = snapshot.at("search").at("statistics");
    const auto& transfers = snapshot.at("transfers").at("statistics");
    const auto& kick = snapshot.at("kick");
    const auto& mute = snapshot.at("mute");
    const std::pair<const char*, const Json&> numeric[]{
        {"uptime_seconds", server.at("uptime_seconds")}, {"connections_accepted", network.at("accepted_connections")},
        {"connections_active", network.at("active_connections")}, {"bytes_received", network.at("received_bytes")},
        {"bytes_sent", network.at("sent_bytes")}, {"users_online", snapshot.at("users").at("online")},
        {"chat_received", snapshot.at("chat").at("received")}, {"search_queries", search.at("queries_received")},
        {"chat_errors", snapshot.at("chat").at("errors")}, {"chat_queued", snapshot.at("chat").at("queued")},
        {"chat_unavailable", snapshot.at("chat").at("unavailable")}, {"chat_refused", snapshot.at("chat").at("refused")},
        {"search_tracked", search.at("tracked_searches")}, {"transfers_ctm", transfers.at("ctm_received")},
        {"transfers_rcm", transfers.at("rcm_received")},
        {"transfers_peer_unsupported", transfers.at("peer_protocol_unsupported")},
        {"transfers_peer_failed", transfers.at("peer_connection_failed")},
    };
    for (const auto& [key, value] : numeric) {
        require(board.at(key) == value.dump(), "Incorrect dashboard counter " + std::string(key));
    }
    require(board.at("kicks_succeeded") == kick.at("succeeded") && board.at("kicks_refused") == kick.at("refused") &&
            board.at("mutes_applied") == mute.at("applied") && board.at("mutes_public_blocked") == mute.at("public_blocked") &&
            board.at("mutes_private_blocked") == mute.at("private_blocked"));
    expect_keys(board, {
        "schema", "core_running", "database_enabled", "uptime_seconds", "users_online", "users_peak",
        "users_logins", "connections_active", "connections_peak", "connections_accepted", "connections_rejected",
        "connections_closed", "security_rejected", "security_closed", "adc_frames", "adcs_handshakes",
        "bytes_received", "bytes_sent", "chat_received", "chat_public", "chat_private", "chat_rejected",
        "chat_flood_limited", "chat_errors", "chat_queued", "chat_unavailable", "chat_refused",
        "search_queries", "search_routed", "search_rejected", "search_results",
        "search_tracked", "transfers_ctm", "transfers_rcm", "transfers_peer_unsupported", "transfers_peer_failed",
        "kicks_succeeded", "kicks_refused", "mutes_applied", "mutes_public_blocked", "mutes_private_blocked",
    });
    require(network.at("accepted_connections") >= 1 && network.at("adc_frames") == 1);
    require(snapshot.at("database") == Json{{"enabled", false}});
    require(mute == Json{{"attempts", "0"}, {"applied", "0"}, {"cleared", "0"}, {"refused", "0"},
                         {"errors", "0"}, {"notice_failures", "0"}, {"public_blocked", "0"}, {"private_blocked", "0"}});
    const auto& config = snapshot.at("configuration");
    require(config.at("mode") == "hub" && config.at("restart_required") == true &&
            config.at("database").at("transport") == "unix" &&
            config.at("database").at("connect_timeout_seconds") == 5 &&
            config.at("authentication").at("login_timeout_seconds") == 30 &&
            config.at("authentication").at("enabled") == false);
    const auto text = snapshot.dump();
    excludes(text, fx.folder.string());
    excludes(text, "/proc");
    const auto& sample = snapshot.at("monitoring");
    expect_keys(sample, {
        "available", "cpu_user_ms", "cpu_system_ms", "cpu_window_ms", "cpu_delta_ms", "rss_bytes",
        "sessions_accepted", "sessions_negotiating", "sessions_identified", "sessions_ready", "sessions_closing",
        "sessions_closed", "sessions_created", "sessions_completed", "login_samples", "login_last_ms",
        "login_max_ms", "reactor_samples", "reactor_last_ms", "reactor_max_ms", "tracked_ips", "tracked_ipv6_64",
        "tracked_ipv6_48", "history_rejected", "accept_rate_pauses", "tls_rate_rejected", "input_rate_closed",
        "parser_work_closed",
    });
    const auto metric = [](const Json& monitor, const char* key) { return std::stoll(monitor.at(key).get<std::string>()); };
    require(sample.at("available") == true && metric(sample, "rss_bytes") > 0 &&
            sample.at("login_samples") == "0" && metric(sample, "reactor_samples") > 0 &&
            metric(sample, "reactor_max_ms") >= metric(sample, "reactor_last_ms") &&
            (sample.at("tracked_ips") == "0" || sample.at("tracked_ips") == "1"));
    for (const auto* key : {"tracked_ipv6_64", "tracked_ipv6_48", "history_rejected", "accept_rate_pauses",
                            "tls_rate_rejected", "input_rate_closed", "parser_work_closed"}) {
        require(sample.at(key) == "0", "Unexpected monitoring counter " + std::string(key));
    }
    constexpr auto window_minimum = 50ms;
    std::this_thread::sleep_for(window_minimum);
    require(fx.get(ready) == Json{{"status", "ready"}});
    const auto next = fx.get();
    require(next.at("server").at("instance_id") == instance_id, "Instance ID changed while the hub was running");
    const auto& again = next.at("monitoring");
    require(metric(again, "cpu_window_ms") >= window_minimum.count() &&
            metric(again, "cpu_user_ms") >= metric(sample, "cpu_user_ms") &&
            metric(again, "cpu_system_ms") >= metric(sample, "cpu_system_ms"));
    const auto log = fx.stop();
    require(!fs::exists(fx.api.endpoint));
    contains(log, "Local API listening");
    excludes(log, fx.api.token);
    excludes(log, private_route);
    excludes(log, fx.folder.string());
    fx.start();
    require(fx.get().at("server").at("instance_id") != instance_id, "Hub reused the instance ID after restart");
    fx.stop(SIGINT);
    require(!fs::exists(fx.api.endpoint));
}

void user_directory(const Programs& programs) {
    Fixture fx(programs);
    fx.start();
    expect_keys(fx.get(users_route, false, 401), {"error"});
    const auto pending = fx.peer();
    auto peer = fx.peer();
    peer.login("WebUser", 7);
    Json result;
    const auto deadline = std::chrono::steady_clock::now() + 2s;
    do {
        result = fx.get(users_route);
        if (!result.at("users").empty()) {
            break;
        }
        std::this_thread::sleep_for(50ms);
    } while (std::chrono::steady_clock::now() < deadline);
    require(result.at("schema") == 1 && result.at("truncated") == false && result.at("users").size() == 1);
    const auto& row = result.at("users").front();
    expect_keys(row, {"nickname", "sid", "transport", "role", "public_muted", "private_muted", "session"});
    require(row.at("nickname") == "WebUser" && row.at("sid") == peer.sid && row.at("transport") == "adc" &&
            row.at("role") == "guest" && row.at("public_muted") == false && row.at("private_muted") == false &&
            std::regex_match(row.at("session").get<std::string>(), std::regex("[1-9][0-9]{0,19}")));
    const auto encoded = result.dump();
    excludes(encoded, adc_identity(7).cid);
    excludes(encoded, "password");
    excludes(encoded, "email");
    excludes(fx.status().dump(), "WebUser");
    fx.decode(fx.request({.method = "POST", .target = users_route}), 405);
    fx.stop();
}

void framing(const Programs& programs) {
    Fixture fx(programs);
    fx.start();
    const std::pair<std::string, std::string> cases[] = {
        {"Content-Length: 1\r\n", "x"}, {"Content-Length: 0\r\n", "x"},
        {"Content-Length: 0\r\ncontent-length: 0\r\n", ""},
        {"Transfer-Encoding: chunked\r\nContent-Length: 0\r\n", ""},
        {"Authorization: Bearer " + fx.api.token + "\r\n", ""}, {"HOST: other\r\n", ""},
        {"Expect: 100-continue\r\n", ""}, {"Upgrade: websocket\r\n", ""},
        {" Folded: bad\r\n", ""}, {"Content-Length : 0\r\n", ""},
    };
    for (const auto& [headers, body] : cases) {
        fx.decode(fx.request({.headers = headers, .body = body}), 400);
    }
    const std::string malformed[] = {
        "GET / HTTP/1.1\nHost: local\n\n", "GET / HTTP/1.1\r\n\r\n",
        std::string("GET / HTTP/1.1\r\nHost: local\r\nX: ") + '\0' + "\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: local\r\nX: \xff\r\n\r\n",
    };
    for (const auto& request : malformed) {
        fx.decode(fx.raw(request), 400);
    }
    const auto head = api_request_head("GET", health_route, fx.api.token) + "X-Pad: ";
    fx.decode(fx.raw(head + std::string(8192 - head.size() - 4, 'a') + "\r\n\r\n"));
    fx.decode(fx.raw(head + std::string(8192, 'a')), 431);
    const auto valid = api_request_head("GET", health_route, fx.api.token) + "\r\n";
    fx.decode(fx.raw(valid + valid), 400);
    fx.decode(fx.request({.headers = "Content-Length: 0\r\n"}));
    require(fx.status().at("network").at("adc_frames") == 0);
}

void client_slots(const Programs& programs) {
    Fixture fx(programs, "max_connections=2\nrequest_timeout=1\n");
    fx.start();
    auto first = fx.connect();
    send_all(first.get(), "GET ");
    require(fx.status().at("api_security").at("pre_auth_evicted") == 1);
    require(read_api_reply(first).empty());
    auto idle = fx.connect();
    send_all(idle.get(), "GET ");
    std::this_thread::sleep_for(150ms);
    send_all(idle.get(), "/");
    require(read_api_reply(idle).empty());
    require(fx.status().at("api_security").at("pre_auth_timeouts") == 1);
    fx.stop();
    require(!fs::exists(fx.api.endpoint));

    Fixture parallel(programs);
    parallel.start();
    std::array<std::future<void>, 8> workers;
    for (auto& worker : workers) {
        worker = std::async(std::launch::async, [&] {
            for (int i = 0; i < 4; ++i) {
                parallel.decode(parallel.request());
            }
        });
    }
    for (auto& worker : workers) {
        worker.get();
    }
    auto held = parallel.connect();
    send_all(held.get(), "GET ");
    parallel.stop();
    require(read_api_reply(held).empty());
}

void rate_and_descriptors(const Programs& programs) {
    Fixture fx(programs);
    fx.start();
    const auto descriptors = fs::path("/proc") / std::to_string(fx.pid()) / "fd";
    const auto count = [&] { return std::distance(fs::directory_iterator(descriptors), fs::directory_iterator{}); };
    const auto baseline = count();
    const auto begin = std::chrono::steady_clock::now();
    for (int request = 0; request < 192; ++request) {
        fx.get(health_route);
    }
    require(std::chrono::steady_clock::now() - begin >= 900ms);
    require(fx.status().at("api_security").at("accept_rate_pauses") > 0);
    require(count() <= baseline + 1);
    fx.stop();
}

void token_rotation(const Programs& programs) {
    Fixture fx(programs, "request_timeout=5\n[hub]\nname_file=hub-name.txt\n");
    const auto name_file = fx.folder / "hub-name.txt";
    write_private_file(name_file, "Original\n");
    fx.start();
    const auto next = random_token();
    const auto publish = [&](fs::perms permissions = fs::perms::owner_read | fs::perms::owner_write) {
        const auto staged = fx.folder / "rotation.tmp";
        write_private_file(staged, next + '\n');
        fs::permissions(staged, permissions);
        fs::rename(staged, fx.token_file);
    };
    const auto request = [&](std::string_view token) {
        return fx.raw(api_request_head("GET", health_route, token) + "\r\n");
    };
    const auto wait_for = [&](unsigned expected) {
        const auto prefix = "HTTP/1.1 " + std::to_string(expected) + ' ';
        const auto deadline = std::chrono::steady_clock::now() + 3s;
        do {
            if (request(next).starts_with(prefix)) {
                return;
            }
            std::this_thread::sleep_for(50ms);
        } while (std::chrono::steady_clock::now() < deadline);
        throw std::runtime_error("Expected HTTP status did not follow token file replacement");
    };
    {
        const auto pending = fx.connect();
        constexpr std::string_view body = "name=Changed";
        const auto header = api_request_head("POST", name_route, fx.api.token) +
            "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: " +
            std::to_string(body.size()) + "\r\n\r\n";
        send_all(pending.get(), header);
        fx.decode(request(fx.api.token));
        publish();
        wait_for(200);
        send_all(pending.get(), body);
        fx.decode(read_api_reply(pending), 401);
    }
    require(read_file(name_file) == "Original\n");
    fx.decode(request(fx.api.token), 401);
    publish(fs::perms::owner_read | fs::perms::owner_write | fs::perms::group_read | fs::perms::others_read);
    wait_for(401);
    publish();
    wait_for(200);
    const auto metrics = fx.status(next).at("api_security");
    require(metrics.at("token_reloads") == 2 && metrics.at("token_reload_failures") >= 1);
    fx.stop();
}

void restart_socket(const Programs& programs) {
    Fixture fx(programs);
    fx.start();
    fx.crash();
    require(fs::is_socket(fx.api.endpoint));
    fx.start();
    require(fs::status(fx.api.endpoint).permissions() == (fs::perms::owner_read | fs::perms::owner_write));
    fx.get();
    fx.stop();
    require(!fs::exists(fx.api.endpoint));
}

void private_files(const Programs& programs) {
    Fixture fx(programs);
    const auto rejected = [&] {
        require(fx.cli() == 1);
        const auto output = read_file(fx.cli_log);
        excludes(output, fx.api.token);
        excludes(output, fx.folder.string());
        excludes(output, "Network listening on");
        require(!fs::exists(fx.api.endpoint));
    };
    fs::permissions(fx.token_file, fs::perms::group_read | fs::perms::others_read, fs::perm_options::add);
    require(fx.cli({"--check-config"}) == 0);
    rejected();
    const auto original = read_file(fx.token_file);
    for (const auto& data : {std::string{}, std::string(63, 'a'), std::string(64, 'g'), std::string(65, 'a'),
                             std::string(4097, 'a'), std::string(32, 'a') + '\0' + std::string(31, 'a')}) {
        write_private_file(fx.token_file, data);
        rejected();
    }
    write_private_file(fx.token_file, original);
    for (const auto& destination : {fx.token_file, fx.ini, fx.api.endpoint}) {
        require(fx.cli({"--log-file", destination.string(), "--check-config"}) == 2);
    }
    const auto alias = fx.folder / "alias.token";
    fs::create_hard_link(fx.token_file, alias);
    require(fx.cli({"--log-file", alias.string(), "--check-config"}) == 2);
    rejected();
    fs::remove(alias);
    write_private_file(fx.api.endpoint, "KEEP");
    require(fx.cli() == 1 && read_file(fx.api.endpoint) == "KEEP");
    fs::remove(fx.api.endpoint);
    fs::create_symlink(fx.token_file, fx.api.endpoint);
    require(fx.cli() == 2 && fs::is_symlink(fx.api.endpoint));
    fs::remove(fx.api.endpoint);
    {
        const Fd stale(::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
        sockaddr_un address{};
        address.sun_family = AF_UNIX;
        require(fx.api.endpoint.native().size() < sizeof(address.sun_path));
        fx.api.endpoint.native().copy(address.sun_path, sizeof(address.sun_path) - 1);
        require(stale.get() >= 0 &&
                ::bind(stale.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0);
    }
    require(fx.cli() == 1 && fs::is_socket(fx.api.endpoint));
    fs::remove(fx.api.endpoint);
    fs::permissions(fx.folder, fs::perms::group_read | fs::perms::group_exec | fs::perms::others_read |
                    fs::perms::others_exec, fs::perm_options::add);
    rejected();
    fs::permissions(fx.folder, fs::perms::owner_all);
    write_private_file(fx.token_file, "invalid");
    require(fx.cli({"--language", "pl"}) == 1);
    contains(read_file(fx.cli_log), "Token API musi");
    write_private_file(fx.token_file, original);

    const auto occupied = bind_ipv4_loopback();
    require(::listen(occupied.get(), 1) == 0);
    require(fx.cli({"--listen", "127.0.0.1:" + std::to_string(ipv4_socket_port(occupied))}) == 1);
    require(!fs::exists(fx.api.endpoint));
}

constexpr unsigned foreign_id = 65534;

void verify_foreign_uid(const fs::path& endpoint) {
    if (::geteuid() == 0) {
        require(::setgroups(0, nullptr) == 0 && ::setgid(foreign_id) == 0 && ::setuid(foreign_id) == 0,
                "Cannot demote fixture client");
    }
    require(::geteuid() == foreign_id && ::getegid() == foreign_id, "Fixture client has the wrong UID or GID");
    const auto socket = connect_api(endpoint);
    const std::string request{std::istreambuf_iterator<char>(std::cin), std::istreambuf_iterator<char>()};
    try {
        send_all(socket.get(), request);
        excludes(read_api_reply(socket), "HTTP/1.1 200");
    } catch (const std::system_error& error) {
        require(error.code() == std::errc::connection_reset || error.code() == std::errc::broken_pipe,
                "Foreign-UID fixture request failed");
    }
}

void peer_uid(const Programs& programs) {
    const auto env_is = [](const char* name, std::string_view expected) {
        const auto* value = std::getenv(name);
        return value != nullptr && value == expected;
    };
    const bool hosted = env_is("GITHUB_ACTIONS", "true") && env_is("RUNNER_ENVIRONMENT", "github-hosted") &&
                        os_release_value("ID") == "ubuntu";
    const bool root = ::geteuid() == 0;
    if (!root && !hosted) {
        std::cout << "Skipping cross-UID check outside a root or hosted Ubuntu harness\n";
        return;
    }
    Fixture fx(programs);
    fx.start();
    std::vector<std::string> arguments{programs.self, "--foreign-uid", fx.api.endpoint.string()};
    if (!root || !programs.setpriv.empty()) {
        require(!programs.setpriv.empty() && (root || !programs.sudo.empty()),
                "Hosted cross-UID fixture requires sudo and setpriv");
        // The build directory can be private. Start the copy after the UID
        // change so LeakSanitizer can inspect the unprivileged probe.
        const auto executable = fx.folder / "uid-probe";
        fs::copy_file(programs.self, executable);
        fs::permissions(executable, fs::perms::owner_read | fs::perms::owner_exec |
                        fs::perms::others_read | fs::perms::others_exec);
        const auto id = std::to_string(foreign_id);
        arguments = {programs.setpriv, "--reuid=" + id, "--regid=" + id,
                     "--clear-groups", "--no-new-privs", "--", executable.string(), "--foreign-uid",
                     fx.api.endpoint.string()};
        if (!root) { arguments.insert(arguments.begin(), {programs.sudo, "-n", "--"}); }
    }
    fs::permissions(fx.folder, fs::perms::others_exec, fs::perm_options::add);
    const auto private_mode = fs::perms::owner_read | fs::perms::owner_write;
    fs::permissions(fx.api.endpoint, private_mode | fs::perms::group_read | fs::perms::group_write |
                    fs::perms::others_read | fs::perms::others_write);
    const auto entry = fx.folder / "foreign-request";
    write_private_file(entry, api_request_head("GET", health_route, fx.api.token) + "\r\n");
    const Fd input(::open(entry.c_str(), O_RDONLY | O_CLOEXEC));
    const Fd output(::open(fx.cli_log.c_str(), O_CREAT | O_WRONLY | O_CLOEXEC, 0600));
    Child probe(std::move(arguments), input.get(), output.get(), output.get());
    const auto exit = probe.wait(10s, "cross-UID API probe");
    require(exit == 0, "Cross-UID API probe failed: " + read_file(fx.cli_log));
    fs::permissions(fx.api.endpoint, private_mode);
    fs::permissions(fx.folder, fs::perms::owner_all);
    fx.get();
    fx.stop();
}

void configuration(const Programs& programs) {
    Fixture fx(programs);
    const auto base = read_file(fx.ini);
    for (const auto* setting : {"port=1234\n", "max_connections=0\n", "request_timeout=31\n", "enabled=on\n"}) {
        write_private_file(fx.ini, base + setting);
        require(fx.cli({"--check-config"}) == 2);
    }
    for (const auto& [from, to] : {std::pair{"enabled=on", "enabled=wrong"}, std::pair{"socket=", "unknown="},
                                    std::pair{"token_file=", "token="}}) {
        auto invalid = base;
        replace_once(invalid, from, to);
        write_private_file(fx.ini, invalid);
        require(fx.cli({"--check-config"}) == 2);
    }
    write_private_file(fx.ini, std::string(network_config) + "[api]\nenabled=off\ntoken_file=missing.token\n");
    fx.start();
    require(!fs::exists(fx.api.endpoint));
    excludes(fx.stop(), "Local API listening");
    auto relative = base;
    replace_once(relative, fx.api.endpoint.string(), "admin.sock");
    replace_once(relative, fx.token_file.string(), "admin.token");
    write_private_file(fx.ini, relative);
    fx.start({"--language", "pl"}, true);
    fx.get();
    contains(fx.stop(), "Lokalne API nasłuchuje");
    require(!fs::exists(fx.api.endpoint));
}

} // namespace

int main(int argc, char** argv) {
    try {
        if (argc == 3 && std::string_view(argv[1]) == "--foreign-uid") {
            verify_foreign_uid(argv[2]);
            return 0;
        }
        require(argc == 5, "Expected hub binary, OpenSSL, sudo and setpriv");
        require(::signal(SIGPIPE, SIG_IGN) != SIG_ERR, "Cannot ignore SIGPIPE in API test harness");
        const Programs programs{argv[1], argv[2], fs::absolute(argv[0]).string(),
                                std::string_view(argv[3]) == "-" ? "" : argv[3],
                                std::string_view(argv[4]) == "-" ? "" : argv[4]};
        const std::pair<const char*, void (*)(const Programs&)> scenarios[]{
            {"Hub name", hub_name}, {"Editable hub profile", hub_profile}, {"Static hub profile", static_profile},
            {"Private login notice", login_notice}, {"Share limits", share_limits}, {"User limits", user_limits},
            {"Hublist settings", hublist_settings}, {"Numbered hublist entries", numbered_hublist},
            {"Full hublist response", full_hublist}, {"Authentication and counters", counters},
            {"User directory privacy", user_directory}, {"HTTP framing and recovery", framing},
            {"API client slots", client_slots}, {"API acceptance and descriptors", rate_and_descriptors},
            {"Token rotation", token_rotation}, {"Socket recovery", restart_socket},
            {"Private file startup checks", private_files}, {"Peer UID", peer_uid}, {"API configuration", configuration},
        };
        bool all_passed = true;
        for (const auto& [name, run] : scenarios) {
            try {
                run(programs);
                std::cout << "PASS " << name << '\n';
            } catch (const std::exception& error) {
                std::cerr << "FAIL " << name << " - " << error.what() << '\n';
                all_passed = false;
            }
        }
        return all_passed ? 0 : 1;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
