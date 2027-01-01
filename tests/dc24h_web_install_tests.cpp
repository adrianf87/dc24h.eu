#include "api_support.hpp"
#include "beta_test_support.hpp"
#include "deployment.hpp"
#include "install_host.hpp"
#include "install_upgrade.hpp"
#include "ipv6_loopback_support.hpp"
#include "release.hpp"
#include "stage4.hpp"
#include "support.hpp"
#include "web_form.hpp"
#include "web_install.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <future>
#include <iterator>
#include <regex>
#include <sstream>
#include <sys/socket.h>
#include <thread>

namespace {
using namespace beta_test;
using dc24h::installer::CertificateStore;
using dc24h::installer::InstallSettings;
using dc24h::installer::SetupPortal;
using dc24h::installer::WebSetupSettings;
using dc24h::installer::web_form;

constexpr auto panel_domain = "panel.example.test";
constexpr auto hub_domain = "hub.example.test";
constexpr auto panel_password = "Fixture.PanelPassword-42!";
constexpr auto adc_password = "Fixture.AdcPassword-45!";
constexpr auto database_password = "Fixture.DatabasePassword-43!";
constexpr auto mail_password = "Fixture.MailPassword-44!";
constexpr auto mail_user = "mail@example.test";

struct Listener {
    int family;
    Fd socket;

    explicit Listener(int selected) : family(selected), socket(::socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0)) {
        const int yes = 1;
        require(socket.get() >= 0);
        require(::setsockopt(socket.get(), SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes)) == 0);
        if (family == AF_INET6) {
            require(::setsockopt(socket.get(), IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof(yes)) == 0);
        }
        require(bind_to(family, socket, 0) == 0 && ::listen(socket.get(), 1) == 0);
    }

    static int bind_to(int family, const Fd& fd, unsigned port) {
        if (family == AF_INET6) {
            sockaddr_in6 endpoint{};
            endpoint.sin6_family = AF_INET6;
            endpoint.sin6_port = htons(static_cast<std::uint16_t>(port));
            endpoint.sin6_addr = in6addr_loopback;
            return ::bind(fd.get(), reinterpret_cast<const sockaddr*>(&endpoint), sizeof(endpoint));
        }
        sockaddr_in endpoint{};
        endpoint.sin_family = AF_INET;
        endpoint.sin_port = htons(static_cast<std::uint16_t>(port));
        endpoint.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        return ::bind(fd.get(), reinterpret_cast<const sockaddr*>(&endpoint), sizeof(endpoint));
    }

    unsigned port() const {
        if (family == AF_INET6) {
            sockaddr_in6 endpoint{};
            socklen_t size = sizeof(endpoint);
            require(::getsockname(socket.get(), reinterpret_cast<sockaddr*>(&endpoint), &size) == 0);
            return ntohs(endpoint.sin6_port);
        }
        return ipv4_socket_port(socket);
    }

    Fd connect() const {
        if (family == AF_INET) {
            return connect_ipv4_loopback(port());
        }
        Fd client(::socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0));
        sockaddr_in6 endpoint{};
        socklen_t size = sizeof(endpoint);
        require(client.get() >= 0 && ::getsockname(socket.get(), reinterpret_cast<sockaddr*>(&endpoint), &size) == 0);
        const timeval timeout{3, 0};
        require(::setsockopt(client.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
        require(::connect(client.get(), reinterpret_cast<sockaddr*>(&endpoint), size) == 0);
        return client;
    }
};

void listeners() {
    using dc24h::installer::verify_tcp_listener;
    const bool ipv6 = cover_ipv6(ipv6_loopback_available(), ipv6_loopback_required(), std::cerr);
    for (const int family : {AF_INET, AF_INET6}) {
        if (family == AF_INET6 && !ipv6) {
            continue;
        }
        const auto* address = family == AF_INET ? "127.0.0.1" : "::1";
        std::string number;
        {
            const Listener active(family);
            number = std::to_string(active.port());
            const auto named = (family == AF_INET ? "127.0.0.1:" : "[::1]:") + number;
            rejects([&] { verify_tcp_listener("ADCS", address, number); }, "ADCS listener " + named + " is unavailable");
            rejects([&] { verify_tcp_listener("ADCS", address, number); }, "[errno " + std::to_string(EADDRINUSE) + ']');
        }
        verify_tcp_listener("ADCS", address, number);
        {
            const Listener active(family);
            number = std::to_string(active.port());
            const auto client = active.connect();
            const Fd server(::accept4(active.socket.get(), nullptr, nullptr, SOCK_CLOEXEC));
            const timeval timeout{3, 0};
            require(server.get() >= 0 && ::setsockopt(server.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
            char received{};
            require(::shutdown(server.get(), SHUT_WR) == 0 && ::recv(client.get(), &received, 1, 0) == 0);
            require(::shutdown(client.get(), SHUT_WR) == 0 && ::recv(server.get(), &received, 1, 0) == 0);
        }
        const Fd plain_probe(::socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0));
        require(plain_probe.get() >= 0);
        require(Listener::bind_to(family, plain_probe, static_cast<unsigned>(std::stoi(number))) == -1 && errno == EADDRINUSE);
        verify_tcp_listener("ADCS", address, number);
    }
    if (ipv6) {
        const Listener ipv4_listener(AF_INET);
        verify_tcp_listener("ADCS", "::", std::to_string(ipv4_listener.port()));
    }
}

class BrowserFixture {
public:
    BrowserFixture(fs::path source, std::string ssl)
        : root(std::move(source)), openssl(std::move(ssl)), release(dc24h::installer::read_upgrade_manifest(root)),
          version(release.at("version").get<std::string>()) {}

    Json context(const Json& installed = nullptr) const {
        return {{"domain", panel_domain}, {"installed", installed},
                {"releases", Json::array({{{"version", version}, {"source", root.string()}}})}};
    }

    Json form(const Json& fields, const Json& installed = nullptr) const {
        return web_form(context(installed), fields);
    }

    void certificate(const fs::path& chain, const fs::path& key, const std::string& domain) const {
        create_loopback_certificate(openssl, chain, key, chain.parent_path() / "openssl.log", "DNS:" + domain, domain);
        fs::permissions(chain, fs::perms::group_write | fs::perms::others_write, fs::perm_options::remove);
    }

    const fs::path root;
    const std::string openssl;
    const Json release;
    const std::string version;
    const Json values{{"action", "new"}, {"db_name", "dc24h_test_install"}, {"db_host", "127.0.0.1"},
        {"db_port", "3306"}, {"db_user", "dc24h_app"}, {"db_password", database_password}, {"domain_mode", "keep"},
        {"web_owner", "PanelOwner"}, {"web_password", panel_password}, {"owner_adc_password", adc_password},
        {"owner_email", "owner@example.test"},
        {"smtp_host", "smtp.example.test"}, {"smtp_port", "465"}, {"smtp_user", mail_user},
        {"smtp_password", mail_password}, {"smtp_starttls", "false"}};
};

void installer_record_publication() {
    using dc24h::installer::publish;
    using dc24h::installer::read_owned;
    const TestDirectory directory("dc24h-installer-record");
    const auto record = directory.path / "installer.json";
    const auto uid = ::geteuid();
    const auto gid = ::getegid();
    constexpr auto original = "{\"port\":7178}\n";
    constexpr auto updated = "{\"port\":7278}\n";

    publish(record, original, 0600, uid, gid);
    rejects([&] { publish(record, updated, 0600, uid, gid); }, "Existing file differs");
    require(read_owned(record, 0600, uid, gid) == original, "Refused replacement modified the record");
    publish(record, updated, 0600, uid, gid, true);
    publish(record, updated, 0600, uid, gid, true);
    require(read_owned(record, 0600, uid, gid) == updated, "Replacement did not publish the updated private record");
    require(std::distance(fs::directory_iterator(directory.path), fs::directory_iterator{}) == 1,
            "Publishing the record left a temporary file");
}

void rollback_after_failed_activation() {
    using dc24h::installer::Strings;
    constexpr auto failed = "dc24h-stage3-adcs.service";
    constexpr auto interrupted = "dc24h-stage4-webadmin.service";
    const Strings units{failed, interrupted};
    std::vector<Strings> commands;
    dc24h::installer::quiesce_activation(units, [&](Strings command) -> std::string {
        commands.push_back(command);
        if (command.at(1) == "show") {
            return command.back() == failed ? "failed\n" : "inactive\n";
        }
        return {};
    });
    const std::vector<Strings> expected{
        {"systemctl", "stop", "--", failed, interrupted},
        {"systemctl", "show", "--property=ActiveState", "--value", "--", failed},
        {"systemctl", "reset-failed", "--", failed},
        {"systemctl", "show", "--property=ActiveState", "--value", "--", interrupted},
    };
    require(commands == expected, "Rollback must stop all attempted units and clear failed state before restoring files");
}

void command_input() {
    dc24h::installer::CommandOptions options;
    const std::string contents = std::string(65536, 'x') + "\n";
    options.input = contents;
    options.capture = true;
    const auto result = dc24h::installer::execute_command({"/bin/cat"}, options);
    require(result.status == 0 && result.output == contents, "Private installer input changed before the child read it");
}

#include "dc24h_web_install_tests_certificate_and_manifest_checks.inc"

void built_release_files() {
    const TestDirectory directory("dc24h-stage4-built-files");
    const auto checkout = directory.path / "source";
    const auto build = directory.path / "build";
    const auto bundle = checkout / "webadmin/dist-server/remote-main.mjs";
    const auto apache = checkout / "config/apache2-webadmin-public.conf.example";
    const auto unit = checkout / "config/dc24h.eu.service.example";
    const auto legacy_unit = checkout / "config/dc24h-stage3-adcs.service.example";
    const auto profile = checkout / "include/dc24h/configuration/hub_profile.hpp";
    const auto language_loader = checkout / "src/configuration/hub_profile.cpp";
    const auto english = checkout / "languages/us/messages.tsv";
    const auto polish = checkout / "languages/pl/messages.tsv";
    const auto node = directory.path / "node24/bin/node";
    const auto hub = build / "dc24h";
    const Json manifest = Json::array({
        {{"component", "hub"}, {"installed_path", "/opt/dc24h/bin/dc24h"}, {"source_path", "build/dc24h"}},
        {{"component", "webadmin"}, {"installed_path", "/opt/dc24h/webadmin/dist/remote-main.mjs"},
         {"source_path", "webadmin/dist-server/remote-main.mjs"}},
        {{"component", "apache"}, {"installed_path", "/etc/apache2/sites-available/dc24h-stage4-webadmin.conf"},
         {"source_path", "config/apache2-webadmin-public.conf.example"}},
        {{"component", "runtime"}, {"installed_path", "/opt/dc24h/node24/bin/node"}, {"source_path", node.string()}},
    });
    for (const auto& path : {hub, bundle, apache, unit, profile, language_loader, english, polish, node}) {
        fs::create_directories(path.parent_path());
        write_private_file(path, "fixture");
    }
    const auto validate = [&] { dc24h::installer::validate_stage4_release_files(checkout, build, manifest); };
    validate();
    for (const auto& path : {hub, bundle, apache, english, polish, node}) {
        fs::remove(path);
        rejects(validate, "Missing release file: " + path.string());
        write_private_file(path, "");
        rejects(validate, "Empty release file: " + path.string());
        write_private_file(path, "fixture");
    }
    write_private_file(unit, "");
    rejects(validate, "Empty release file: " + unit.string());
    fs::remove(unit);
    rejects(validate, "Missing release file: " + legacy_unit.string());
    write_private_file(legacy_unit, "fixture");
    fs::remove(english);
    fs::remove(polish);
    rejects(validate, "Missing release file: " + english.string());
    fs::remove(language_loader);
    validate();
}

void setup_portal(const BrowserFixture& fixture, const fs::path& support, std::string_view scheme) {
    const TestDirectory directory("dc24h-web-setup");
    const auto socket = directory.path / "setup.sock";
    const auto origin = dc24h::installer::origin(scheme, panel_domain, "17178");
    constexpr auto token = "fixture-token";
    SetupPortal portal(support, socket, fixture.root / "scripts/web-installer", token,
        {{"scheme", scheme}, {"versions", Json::array({fixture.version})}}, fixture.context());
    portal.start(origin);
    const auto request = [&](std::string_view method, std::string_view route, std::string_view body = "",
                             std::string_view host = "", std::string_view supplied = "", std::size_t declared = 0) {
        const auto fd = connect_api(socket);
        auto text = std::string(method) + " " + std::string(route) + " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n";
        if (!host.empty()) {
            text += "Origin: " + std::string(host) + "\r\n";
        }
        if (!supplied.empty()) {
            text += "X-DC24H-Setup-Token: " + std::string(supplied) + "\r\n";
        }
        if (method == "POST") {
            text += "Content-Type: application/json\r\nContent-Length: " + std::to_string(declared ? declared : body.size()) + "\r\n";
        }
        text += "\r\n";
        text += body;
        send_all(fd.get(), text);
        return parse_api_reply(read_api_reply(fd), "HTTP/1.0");
    };
    const auto body = fixture.values.dump();
    require(request("GET", "/").status == 200);
    require(request("GET", "/status").status == 403);
    require(request("POST", "/install", "", "https://other.test", token, body.size()).status == 403);
    require(request("POST", "/install", "", origin, "invalid", body.size()).status == 403);
    require(request("POST", "/install", R"({"action":[]})", origin, token).status == 400);
    require(request("POST", "/install", R"({"action":"new","action":"upgrade"})", origin, token).status == 400);
    require(request("POST", "/install", body, origin, token).status == 202);
    require(portal.wait_for_form().at("target").at("name") == fixture.values.at("db_name"));
    require(request("POST", "/install", "", origin, token, body.size()).status == 409);
    portal.update("Native fixture running");
    const auto status = request("GET", "/status", "", origin, token);
    require(status.status == 200 && status.body.find(database_password) == status.body.npos);
    auto completion = std::async(std::launch::async, [&] {
        portal.finish({{"state", "done"}, {"message", "Fixture succeeded"}});
    });
    for (int attempt = 0; attempt < 20; ++attempt) {
        if (request("GET", "/status", "", origin, token).body.find("Fixture succeeded") != std::string::npos) {
            completion.get();
            return;
        }
        std::this_thread::sleep_for(20ms);
    }
    require(false, "Browser did not read the installation result");
}
} // namespace

int main(int argc, char** argv) {
    return beta_test::test_main([&] {
        require(argc == 4, "Usage: dc24h_web_install_tests SOURCE OPENSSL INSTALL-SUPPORT");
        const BrowserFixture fixture(argv[1], argv[2]);
        const auto check = [](const char* description, const auto& test) {
            try {
                test();
            } catch (const Json::exception& error) {
                throw std::runtime_error(std::string(description) + ": " + error.what());
            }
        };
        listeners();
        installer_record_publication();
        rollback_after_failed_activation();
        command_input();
        check("Certificate and endpoint settings", [&] { certificates(fixture); });
        check("Setup form and bootstrap configuration", [&] { form_and_bootstrap(fixture); });
        check("Upgrade manifest and file inventory", [&] { manifests(fixture); });
        built_release_files();
        check("Unix browser setup service with HTTPS", [&] { setup_portal(fixture, argv[3], "https"); });
        check("Unix browser setup service with HTTP", [&] { setup_portal(fixture, argv[3], "http"); });
    });
}
