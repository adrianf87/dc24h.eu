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

#include "api_process_tests_hub_fixture.inc"

#include "api_process_tests_shares_and_hublist.inc"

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

#include "api_process_tests_status_and_credentials.inc"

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
