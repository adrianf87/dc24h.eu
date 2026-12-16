#include "api_support.hpp"
#include "beta_test_support.hpp"
#include "certificates.hpp"
#include "support.hpp"
#include "installer_test_support.hpp"
#include "ipv6_loopback_support.hpp"

#include <arpa/inet.h>

#include <cerrno>
#include <cstring>
#include <map>
#include <algorithm>
#include <array>
#include <regex>
#include <sstream>

namespace {
using namespace installer_test;
using Json = nlohmann::json;

constexpr auto panel_domain = "panel.example.test";
constexpr auto hub_domain = "hub.example.test";
constexpr auto panel_password = "Fixture.PanelPassword-42!";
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

    int port() const {
        if (family == AF_INET6) {
            sockaddr_in6 endpoint{};
            socklen_t size = sizeof(endpoint);
            require(::getsockname(socket.get(), reinterpret_cast<sockaddr*>(&endpoint), &size) == 0);
            return ntohs(endpoint.sin6_port);
        }
        return static_cast<int>(ipv4_socket_port(socket));
    }

    Fd connect() const {
        if (family == AF_INET) {
            return connect_ipv4_loopback(static_cast<unsigned>(port()));
        }
        Fd client(::socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0));
        sockaddr_in6 endpoint{};
        socklen_t size = sizeof(endpoint);
        require(client.get() >= 0 && ::getsockname(socket.get(), reinterpret_cast<sockaddr*>(&endpoint), &size) == 0);
        const timeval timeout{3, 0};
        require(::setsockopt(client.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
        require(::connect(client.get(), reinterpret_cast<const sockaddr*>(&endpoint), size) == 0);
        return client;
    }
};

class BrowserTests {
public:
    BrowserTests(fs::path root, std::string openssl) : root_(std::move(root)), openssl_(std::move(openssl)),
        release_(call(upgrade_.attr("release_for"), {installer_, path(root_)})),
        releases_(dict()),
        web_(call(browser_.attr("WebSettings"), {"http", panel_domain, "80", "127.0.0.1", "", none(), "/opt/node24-release", "2"})),
        values_(dict({{"action", "new"}, {"db_name", "dc24h_test_install"}, {"db_host", "127.0.0.1"}, {"db_port", "3306"},
            {"db_user", "dc24h_app"}, {"db_password", database_password}, {"domain_mode", "keep"},
            {"web_owner", "PanelOwner"}, {"web_password", panel_password}, {"owner_email", "owner@example.test"},
            {"smtp_host", "smtp.example.test"}, {"smtp_port", "465"}, {"smtp_user", mail_user},
            {"smtp_password", mail_password}, {"smtp_starttls", "false"}})) {
        releases_.set(release_.attr("version"), release_);
    }

    void listeners() const;
    void terminal_and_packages() const;
    void certificates() const;
    void fresh_install_and_smtp() const;
    void upgrades() const;
    void manifests() const;
    void setup_http() const;

private:
    Object form(const Object& values, const Object& installed = none(), const Object* web = nullptr) const {
        return call(browser_.attr("form_settings"), {installer_, web ? *web : web_, installed, releases_, values});
    }

    void certificate(const fs::path& chain, const fs::path& key, const std::string& domain) const {
        create_loopback_certificate(openssl_, chain, key, chain.parent_path() / "openssl.log", "DNS:" + domain, domain);
    }

    const fs::path root_;
    const std::string openssl_;
    const Object installer_ = module("install_dc24h");
    const Object browser_ = module("dc24h_web_install");
    const Object upgrade_ = module("web_upgrade_support");
    const Object release_;
    const Object releases_;
    const Object web_;
    const Object values_;
};

void BrowserTests::listeners() const {
    const auto probe = installer_.attr("verify_tcp_listener");
    const bool ipv6 = cover_ipv6(ipv6_loopback_available(), ipv6_loopback_required(), std::cerr);
    for (const int family : {AF_INET, AF_INET6}) {
        if (family == AF_INET6 && !ipv6) {
            continue;
        }
        const auto* address = family == AF_INET ? "127.0.0.1" : "::1";
        int port;
        {
            const Listener active(family);
            port = active.port();
            const auto named = call(installer_.attr("listener_address"), {address, port}).str();
            rejects([&] { call(probe, {"ADCS", address, port}); }, "ADCS listener " + named + " is unavailable");
            rejects([&] { call(probe, {"ADCS", address, port}); }, "[errno " + std::to_string(EADDRINUSE) + ']');
            rejects([&] { call(probe, {"ADCS", address, port}); }, std::strerror(EADDRINUSE));
        }
        call(probe, {"ADCS", address, port});

        {
            const Listener active(family);
            port = active.port();
            const auto client = active.connect();
            const Fd server(::accept4(active.socket.get(), nullptr, nullptr, SOCK_CLOEXEC));
            const timeval timeout{3, 0};
            require(server.get() >= 0 && ::setsockopt(server.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
            // The first FIN puts the server in TIME_WAIT.
            char received;
            require(::shutdown(server.get(), SHUT_WR) == 0 && ::recv(client.get(), &received, 1, 0) == 0);
            require(::shutdown(client.get(), SHUT_WR) == 0 && ::recv(server.get(), &received, 1, 0) == 0);
        }
        const Fd plain_probe(::socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0));
        require(plain_probe.get() >= 0);
        require(Listener::bind_to(family, plain_probe, static_cast<unsigned>(port)) == -1 && errno == EADDRINUSE);
        call(probe, {"ADCS", address, port});
    }
    if (ipv6) {
        const Listener ipv4_listener(AF_INET);
        call(probe, {"ADCS", "::", ipv4_listener.port()});
    }
}

void BrowserTests::terminal_and_packages() const {
    const auto installed = response({{"returncode", 0}, {"stdout", "installed"}});
    const auto missing = response({{"returncode", 1}, {"stdout", ""}});
    const auto package_query = mock({{"side_effect", tuple({missing, installed, missing})}});
    {
        const Patch patch(browser_.attr("subprocess"), "run", package_query);
        rejects([&] { call(browser_.attr("check_packages"), {installer_}); }, "apache2, mariadb-client");
    }
    const auto package_calls = package_query.attr("call_args_list").sequence();
    const std::array packages{"apache2", "mariadb-server", "mariadb-client"};
    require(package_calls.size() == packages.size());
    for (std::size_t index = 0; index < packages.size(); ++index) {
        equals(package_calls[index].attr("args").item(0).item(-1), packages[index]);
    }

    const TestDirectory directory("dc24h-web-terminal");
    fs::create_directory(directory.path / "bin");
    write_private_file(directory.path / "bin/node", "");
    write_private_file(directory.path / "bin/npm", "");
    constexpr auto lineage = "/etc/letsencrypt/live/panel.example.test";
    const auto ask = mock({{"side_effect", tuple({"2", "2", panel_domain, lineage, "443"})}});
    const auto load = mock({{"return_value", "fixture"}});
    const Patch questions(installer_, "ask", ask);
    const Patch node(installer_, "default_node_dir", mock({{"return_value", directory.path.string()}}));
    const Patch check(installer_, "validate_node_version", mock());
    const Patch wan(installer_, "detect_wan_ipv4", mock({{"return_value", "127.0.0.1"}}));
    const Patch run(installer_, "run", mock({{"return_value", response({{"stdout", "2\n"}})}}));
    const Patch cert(browser_, "certificate_from", load);
    const auto settings = call(browser_.attr("terminal_settings"), {installer_});
    equals(settings.attr("scheme"), "https");
    equals(settings.attr("certificate_mode"), "letsencrypt");
    equals(ask.attr("call_args_list").item(3).attr("args").item(2), lineage);
    call(load.attr("assert_called_once_with"), {installer_, lineage, panel_domain, "letsencrypt"});
}

void BrowserTests::certificates() const {
    const TestDirectory directory("dc24h-web-certs");
    const auto chain = directory.path / "cert.pem";
    const auto key = directory.path / "privkey.pem";
    certificate(chain, key, panel_domain);
    const auto from = browser_.attr("certificate_from");
    const auto cert = call(from, {installer_, directory.path.string(), panel_domain, "custom"});
    equals(cert.attr("public_trust"), false);
    rejects([&] { call(from, {installer_, directory.path.string(), "wrong.example.test", "custom"}); });
    const auto https = call(browser_.attr("WebSettings"), {"https", panel_domain, "443", "127.0.0.1", "custom", cert, "/usr", "1"});
    const auto render = browser_.attr("setup_apache_config");
    const auto vhost = call(render, {https, "/run/setup.sock", "17178"}).str();
    contains(vhost, "Listen 127.0.0.1:17178 https");
    contains(vhost, "SSLCertificateFile \"" + chain.string() + '"');
    excludes(call(render, {web_, "/run/setup.sock", "17178"}).str(), "SSLEngine");
    using dc24h::installer::CertificateError;
    using dc24h::installer::CertificateStore;
    const auto rejects_certificate = [](const auto& operation) {
        try {
            operation();
        } catch (const CertificateError&) {
            return;
        }
        throw std::runtime_error("Expected native certificate rejection");
    };

    const auto uid = ::geteuid();
    const auto live = directory.path / "letsencrypt/live";
    const auto archive = directory.path / "letsencrypt/archive";
    const auto panel_input = directory.path / "webadmin/fullchain.pem";
    const CertificateStore store(directory.path / "ssl", uid, live, archive, panel_input);
    const Json domains{{"hub", hub_domain}, {"webadmin", panel_domain}};
    for (const auto& [target, domain] : {std::pair{"hub", hub_domain}, {"webadmin", panel_domain}}) {
        const auto source = directory.path / target;
        fs::create_directory(source);
        fs::permissions(source, fs::perms::owner_all);
        const auto fullchain = source / "fullchain.pem";
        const auto private_key = source / "privkey.pem";
        certificate(fullchain, private_key, domain);
        store.import_files(target, domain, fullchain, private_key, "custom");
    }
    store.save_domains(domains);
    const auto status = store.status();
    require(status.at("hub").at("domain") == hub_domain && status.at("webadmin").at("domain") == panel_domain);
    require(status.at("hub").at("mode") == "custom");
    const CertificateStore wrong_owner(directory.path / "ssl", uid + 1);
    rejects_certificate([&] { (void)wrong_owner.status(); });

    const fs::path hub_current = status.at("hub").at("directory").get<std::string>();
    const fs::path panel_current = status.at("webadmin").at("directory").get<std::string>();
    require(read_file(hub_current / "fullchain.pem") == read_file(directory.path / "hub/fullchain.pem"));
    require(read_file(panel_current / "fullchain.pem") == read_file(panel_input));
    require(fs::status(hub_current / "privkey.pem").permissions() == (fs::perms::owner_read | fs::perms::owner_write));
    const auto previous = fs::read_symlink(hub_current);
    rejects_certificate([&] { store.select("hub", "wrong.example.test", "custom"); });
    const fs::path staged = status.at("hub").at("staged_directory").get<std::string>();
    write_private_file(staged / "privkey.pem", read_file(directory.path / "webadmin/privkey.pem"));
    rejects_certificate([&] { store.select("hub", hub_domain, "custom"); });
    require(fs::read_symlink(hub_current) == previous);

    const auto lineage = live / "panel.example.test-0001";
    const auto archived = archive / lineage.filename();
    fs::create_directories(lineage);
    fs::create_directories(archived);
    for (const auto& [name, version] : {std::pair{"fullchain.pem", "fullchain1.pem"}, {"privkey.pem", "privkey1.pem"}}) {
        fs::copy_file(directory.path / "webadmin" / name, archived / version);
        fs::create_symlink(fs::path("../../archive") / lineage.filename() / version, lineage / name);
    }
    store.select("webadmin", panel_domain, "letsencrypt", lineage.string());
    require(store.status().at("webadmin").at("directory") == lineage.string());
    require(read_file(panel_current / "fullchain.pem") == read_file(panel_input));
    require(fs::read_symlink(hub_current) == previous);
    rejects_certificate([&] { store.select("webadmin", panel_domain, "letsencrypt", (live / "../archive").string()); });
    fs::rename(archived / "privkey1.pem", archived / "privkey2.pem");
    fs::remove(lineage / "privkey.pem");
    fs::create_symlink(fs::path("../../archive") / lineage.filename() / "privkey2.pem", lineage / "privkey.pem");
    rejects_certificate([&] { store.select("webadmin", panel_domain, "letsencrypt", lineage.string()); });

    require(dc24h::installer::default_hub_home("Łódź ＤＣ") == "/var/lib/dc24h.eu/lodz-dc");
    require(dc24h::installer::default_hub_home("東京") == "/var/lib/dc24h.eu/hub-130016b2599b");
    require(dc24h::installer::valid_hub_home("/srv/dc24h.eu") &&
            !dc24h::installer::valid_hub_home("/srv/./dc24h.eu") &&
            !dc24h::installer::valid_hub_home("/var/lib/dc24h-stage3/nested"));

    constexpr auto web_chain = "/etc/letsencrypt/live/panel.example.test/fullchain.pem";
    constexpr auto custom_chain = "/srv/input/hub/fullchain.pem";
    const auto create = browser_.attr("Certificate");
    const auto web_cert = call(create, {web_chain, "/etc/letsencrypt/live/panel.example.test/privkey.pem", true});
    const auto hub_cert = call(create, {custom_chain, "/srv/input/hub/privkey.pem", false});
    const auto tls = call(browser_.attr("WebSettings"), {"https", panel_domain, "443", "127.0.0.1", "letsencrypt", web_cert, "/usr", "1"});
    const auto parsed = form(copy(values_, {{"domain_mode", "split"}, {"web_domain", panel_domain}, {"hub_domain", hub_domain},
        {"web_cert_mode", "letsencrypt"}, {"hub_cert_mode", "custom"}, {"hub_cert_dir", "/srv/input/hub"}}), none(), &tls);
    const auto load = mock({{"side_effect", tuple({web_cert, hub_cert})}});
    const Patch load_certs(browser_, "certificate_from", load);
    const Patch resolve(installer_, "resolve_bind_ipv6", mock({{"return_value", none()}}));
    const auto endpoints = call(browser_.attr("endpoint_settings"), {installer_, tls, parsed, none()}).sequence();
    require(endpoints.size() == 4);
    equals(endpoints[0].attr("fullchain"), web_chain);
    equals(endpoints[1].attr("fullchain"), custom_chain);
    equals(endpoints[2], hub_cert);
    equals(endpoints[3], false);
    const auto calls = load.attr("call_args_list").sequence();
    require(calls.size() == 2);
    equals(calls[0].attr("args"), tuple({installer_, "/etc/letsencrypt/live/panel.example.test", panel_domain, "letsencrypt"}));
    equals(calls[1].attr("args"), tuple({installer_, "/srv/input/hub", hub_domain, "custom"}));
}

std::map<std::string, std::string> input_fields(const Object& invocation) {
    std::istringstream input(invocation.attr("kwargs").item("input").str());
    std::map<std::string, std::string> result;
    for (std::string line; std::getline(input, line);) {
        const auto separator = line.find('=');
        require(separator != line.npos, "Invalid bootstrap field");
        result.emplace(line.substr(0, separator), line.substr(separator + 1));
    }
    return result;
}

void BrowserTests::fresh_install_and_smtp() const {
    const auto fresh = form(values_);
    equals(fresh.attr("web_owner"), values_.item("web_owner"));
    equals(fresh.attr("previous_hub_owner"), none());
    equals(fresh.attr("owner_password"), panel_password);
    equals(fresh.attr("hub_domain"), fresh.attr("web_domain"));
    equals(fresh.attr("hub_home"), "/var/lib/dc24h.eu/panel.example.test");
    excludes(Object::take(PyObject_Repr(fresh.get())).str(), panel_password);
    const auto split = copy(values_, {{"domain_mode", "split"}, {"web_domain", "new-panel.example.test"}, {"hub_domain", hub_domain}});
    const auto separated = form(split);
    equals(separated.attr("web_domain"), "new-panel.example.test");
    equals(separated.attr("hub_domain"), hub_domain);
    equals(separated.attr("hub_home"), "/var/lib/dc24h.eu/hub.example.test");
    const auto named = form(copy(split, {{"hub_name", "Polska"}}));
    equals(named.attr("hub_name"), "Polska");
    equals(named.attr("hub_home"), "/var/lib/dc24h.eu/polska");
    const auto custom = copy(split, {{"hub_name", "Europe"}, {"hub_home", "/srv/dc24h/hub-one"}});
    equals(form(custom).attr("hub_name"), "Europe");
    equals(form(custom).attr("hub_home"), "/srv/dc24h/hub-one");
    std::string long_name;
    for (int index = 0; index < 33; ++index) {
        long_name += "ą";
    }
    for (const auto& invalid : {std::string("Polska\nEurope"), long_name, std::string("..\u200b")}) {
        rejects([&] { form(copy(custom, {{"hub_name", invalid}})); }, "nazwę huba");
    }
    for (const auto* invalid : {"relative/hub", "/srv/../etc/hub", "/var/lib/dc24h-stage3/other", "/srv/hub%d"}) {
        rejects([&] { form(copy(custom, {{"hub_home", invalid}})); }, "katalogu domowego");
    }
    for (const auto& [key, value] : {std::pair{"shared_owner", "no"}, {"hub_owner", "OtherOwner"},
                                    {"hub_password", "Fixture.OtherPassword-44!"}, {"owner_cid", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}) {
        rejects([&] { form(copy(values_, {{key, value}})); }, "jednym kontem");
    }
    for (const auto* key : {"db_password", "smtp_password"}) {
        rejects([&] { form(copy(values_, {{key, panel_password}})); }, "różnych haseł");
    }
    equals(fresh.attr("smtp").item("SMTP_FROM"), mail_user);
    require(!fresh.attr("smtp").item("SMTP_FROM").equal(fresh.attr("owner_email")));
    const auto alias = copy(values_, {{"smtp_from", "authorized@example.test"}});
    equals(form(alias).attr("smtp").item("SMTP_FROM"), "authorized@example.test");
    rejects([&] { form(copy(values_, {{"smtp_user", "login"}})); }, "adres nadawcy");
    equals(form(copy(alias, {{"smtp_user", "login"}})).attr("smtp").item("SMTP_FROM"), "authorized@example.test");

    const auto markup = read_file(root_ / "scripts/web-installer/index.html");
    const auto script = read_file(root_ / "scripts/web-installer/setup.js");
    for (const auto* name : {"name=\"web_owner\"", "name=\"web_password\""}) {
        const auto found = markup.find(name);
        require(found != markup.npos && markup.find(name, found + 1) == markup.npos);
    }
    for (const auto* name : {"shared_owner", "hub_owner", "hub_password", "hub-account", "owner_cid"}) {
        excludes(markup, name);
        excludes(script, name);
    }

    const auto run = mock();
    const Patch command(installer_, "run", run);
    const auto db = fresh.attr("target");
    const auto record = dict({{"id", std::string(64, 'a')}, {"web_password", std::string(64, 'b')},
                              {"plan", dict({{"hub_home", fresh.attr("hub_home")}})}});
    const auto web = call(installer_.attr("Endpoint"), {panel_domain, "127.0.0.1", "127.0.0.1", "80", "", ""});
    const auto credentials = dict({{"webadmin_owner", panel_password}, {"hub_db", database_password},
                                   {"root", database_password}, {"smtp", mail_password}});
    call(installer_.attr("bootstrap"), {record, web, db.attr("name"), db.attr("user"), db.attr("user"), db.attr("host"),
        db.attr("port"), "", fresh.attr("web_owner"), fresh.attr("owner_email"), fresh.attr("previous_hub_owner"),
        credentials, fresh.attr("smtp")}, {{"web_scheme", "http"}, {"existing_database_account", true}});
    call(run.attr("assert_called_once"));
    equals(run.attr("call_args").attr("args"), tuple({"/usr/local/sbin/dc24h-stage4-init", "--stdin"}));
    const auto fields = input_fields(run.attr("call_args"));
    require(fields.at("HUB_OWNER_SHARED") == "true" && fields.at("KEEP_OWNERS") == "false");
    require(fields.at("ADMIN_USERNAME") == "PanelOwner" && fields.at("HUB_OWNER_USERNAME") == fields.at("ADMIN_USERNAME"));
    require(fields.at("HUB_OWNER_PASSWORD") == fields.at("ADMIN_INITIAL_PASSWORD"));
    require(fields.at("OWNER_ADC_CID").empty() && fields.at("HUB_HOME") == fresh.attr("hub_home").str());

    const auto smtp = dict({{"SMTP_FROM", mail_user}});
    const auto verify = browser_.attr("verify_smtp_delivery");
    call(verify, {installer_, smtp});
    const auto arguments = run.attr("call_args").attr("args");
    for (const auto& [index, word] : {std::pair{0, "runuser"}, {1, "-u"}, {2, "dc24h-webadmin"}, {3, "--"}}) {
        equals(arguments.item(index), word);
    }
    contains(run.attr("call_args").attr("kwargs").item("input").str(), "From: mail@example.test\nTo: mail@example.test");
    call(verify, {installer_, smtp, "/srv/dc24h/hub-one"});
    equals(run.attr("call_args").attr("args").item(5), "--file=/srv/dc24h/hub-one/webadmin/mail/.msmtprc");
    run.set_attr("side_effect", call(module("subprocess").attr("CalledProcessError"), {65, "msmtp"}));
    rejects([&] { call(verify, {installer_, smtp}); }, "Test SMTP");
}

void BrowserTests::upgrades() const {
    const auto version = release_.attr("version");
    const auto plan = dict({{"database", "previous_hub"}, {"hub", dict({{"domain", "old-hub.example.test"}})},
        {"webadmin", dict({{"domain", "old-panel.example.test"}})}, {"webadmin_owner", "PreviousPanel"},
        {"hub_owner", "PreviousOwner"}});
    const auto old = dict({{"plan", plan}});
    const auto shared = copy(values_, {{"action", "upgrade"}, {"release", version}});
    const auto same_values = copy(shared, {{"database_mode", "same"}, {"db_name", "previous_hub"}});
    const auto same = form(same_values, old);
    require(same.attr("target").is(same.attr("source")));
    equals(same.attr("web_owner"), "PreviousPanel");
    equals(same.attr("previous_hub_owner"), "PreviousOwner");
    equals(same.attr("owner_password"), "");
    equals(same.attr("web_domain"), "old-panel.example.test");
    equals(same.attr("hub_domain"), "old-hub.example.test");
    equals(same.attr("hub_home"), none());
    require(!same.attr("smtp").truth());

    plan.set("hub_home", "/srv/dc24h/recorded");
    equals(form(same_values, old).attr("hub_home"), "/srv/dc24h/recorded");
    rejects([&] { form(copy(same_values, {{"hub_home", "/srv/dc24h/other"}}), old); }, "katalogu zapisanego");
    const auto replaced = form(copy(same_values, {{"smtp_mode", "replace"}}), old);
    equals(replaced.attr("preserve_accounts"), true);
    equals(replaced.attr("web_owner"), "PreviousPanel");
    equals(replaced.attr("owner_password"), "");
    equals(replaced.attr("owner_email"), "");
    equals(replaced.attr("smtp").item("SMTP_FROM"), mail_user);
    const auto run = mock();
    const Patch command(installer_, "run", run);
    const auto db = replaced.attr("target");
    const auto web = call(installer_.attr("Endpoint"), {panel_domain, "127.0.0.1", "127.0.0.1", "80", "", ""});
    const auto record = dict({{"id", std::string(64, 'a')}, {"web_password", std::string(64, 'b')}});
    const auto credentials = dict({{"webadmin_owner", ""}, {"hub_db", db.attr("password")}, {"root", db.attr("password")},
                                   {"smtp", replaced.attr("smtp_password")}});
    call(installer_.attr("bootstrap"), {record, web, db.attr("name"), db.attr("user"), db.attr("user"), db.attr("host"),
        db.attr("port"), "", replaced.attr("web_owner"), "", replaced.attr("previous_hub_owner"), credentials, replaced.attr("smtp")},
        {{"existing_database_account", true}, {"keep_owners", true}});
    const auto fields = input_fields(run.attr("call_args"));
    require(fields.at("SMTP_REPLACE") == "true" && fields.at("KEEP_OWNERS") == "true" && fields.at("SMTP_FROM") == mail_user);

    const auto separate = copy(shared, {{"old_db_name", "previous_hub"}, {"old_db_host", "old-db.example.test"},
        {"old_db_port", "4406"}, {"old_db_user", "old_hub"}, {"old_db_password", "Fixture.OldDbPassword42"}});
    const auto copied = form(copy(separate, {{"database_mode", "copy"}}), old);
    const auto fresh = form(copy(separate, {{"database_mode", "fresh"}}), old);
    equals(copied.attr("preserve_accounts"), true);
    equals(copied.attr("previous_hub_owner"), "PreviousOwner");
    equals(fresh.attr("preserve_accounts"), false);
    equals(fresh.attr("previous_hub_owner"), none());
    equals(fresh.attr("owner_password"), panel_password);
    equals(fresh.attr("web_owner"), "PanelOwner");
    require(!fresh.attr("target").attr("name").equal(fresh.attr("source").attr("name")));
    rejects([&] { form(copy(separate, {{"database_mode", "copy"}, {"release", "/etc"}}), old); }, "release");
}

void BrowserTests::manifests() const {
    const auto meta = call(installer_.attr("release_metadata"), {path(root_)});
    const auto version = meta.item("hub_version").str();
    const std::string rc1 = "0.9.20-rc.1+build.";
    const std::string rc2 = "0.9.20-rc.2+build.";
    const std::regex current(R"(0\.9\.20-rc\.2\+build\.([1-9][0-9]*))");
    std::smatch parsed;
    require(std::regex_match(version, parsed, current));
    const auto build = std::stoi(parsed[1]);
    const auto stage4 = module("installer_support");
    const auto manifest = call(stage4.attr("planned_manifest"), {path(root_), path("/opt/node24/bin/node")}).sequence();
    const auto has_path = [&](std::string_view expected_path) {
        return std::ranges::any_of(manifest, [&](const auto& entry) {
            return entry.item("installed_path").str() == expected_path;
        });
    };
    require(has_path("/opt/dc24h/bin/dc24h-install-support") &&
            !has_path("/opt/dc24h/scripts/dc24h_certificates.py"),
            "Build 74 inventory must replace the certificate controller");
    require(std::ranges::any_of(manifest, [](const auto& entry) {
        return entry.item("installed_path").str() == "/usr/local/sbin/dc24h-stage4-init" &&
               entry.item("source_path").str() == "build/dc24h-stage4-init";
    }), "The bootstrap path must remain in the upgrade inventory");
    equals(release_.attr("version"), version);
    equals(meta.item("webadmin_version"), version);
    equals(meta.item("db_schema_version"), "dc24h.eu RC.2 Build " + std::to_string(build));
    equals(meta.item("release_name"), meta.item("db_schema_version"));
    equals(release_.attr("hub_migration"), 13);
    equals(release_.attr("webadmin_migration"), 11);

    std::vector<std::string> expected;
    for (int source = 20; source <= build; ++source) {
        expected.push_back((source <= 41 ? rc1 : rc2) + std::to_string(source));
    }
    const auto accepts = release_.attr("accepts");
    const auto actual = release_.attr("from_versions").sequence();
    require(actual.size() == expected.size());
    const auto installed = [](const std::string& value, int native, int panel) {
        return dict({{"version", value}, {"native", native}, {"webadmin", panel}});
    };
    for (std::size_t index = 0; index < expected.size(); ++index) {
        equals(actual[index], expected[index]);
        call(accepts, {installed(expected[index], 12, 7)});
    }
    for (int source = 53; source <= build; ++source) {
        call(accepts, {installed(rc2 + std::to_string(source), 13, 11)});
    }
    for (const auto& invalid : {installed(rc2 + std::to_string(build + 1), 12, 7), installed(rc1 + std::to_string(build), 12, 7),
        installed(expected[expected.size() - 2], 14, 6), installed(expected[expected.size() - 2], 12, 12), installed("0.1.0", 1, 1)}) {
        rejects([&] { call(accepts, {invalid}); }, "no upgrade path");
    }

    const auto previous = rc1 + "38";
    const auto legacy = Json::parse(read_file(root_ / "config/upgrades" / (previous + ".json")));
    const auto& from = legacy.at("from");
    require(legacy.at("version") == previous && legacy.at("hub_migration") == 12 && legacy.at("webadmin_migration") == 8);
    require(std::find(from.begin(), from.end(), version) == from.end());

    const auto directory = root_ / "database/stage4";
    std::vector<fs::path> sql;
    for (const auto& entry : fs::directory_iterator(directory)) {
        if (entry.path().extension() == ".sql") {
            sql.push_back(entry.path());
        }
    }
    std::sort(sql.begin(), sql.end());
    require(!sql.empty());
    const auto checksums = Object::take(PyList_New(0));
    for (std::size_t index = 0; index < sql.size(); ++index) {
        checked(PyList_Append(checksums.get(), list({std::to_string(index + 1), beta_test::file_sha256(sql[index])}).get()));
    }
    const auto shipped = upgrade_.attr("shipped_procedures");
    const auto procedures = call(shipped, {path(directory), checksums}).str();
    contains(procedures, "DELIMITER //");
    contains(procedures, "WHERE a.id=aid AND a.role='owner' AND a.revision=expected");
    contains(procedures, "CREATE OR REPLACE PROCEDURE stage4_confirm_registration");
    checksums.set(-1, list({std::to_string(sql.size()), std::string(64, 'x')}));
    rejects([&] { call(shipped, {path(directory), checksums}); }, "ledger");
}

void BrowserTests::setup_http() const {
    const TestDirectory directory("dc24h-web-setup");
    const auto socket = directory.path / "setup.sock";
    constexpr auto origin = "http://panel.example.test:17178";
    constexpr auto token = "fixture-token";
    const auto context = call(browser_.attr("form_context"), {web_, none(), releases_});
    const auto server = call(browser_.attr("SetupServer"),
                             {path(socket), token, dict({{"versions", tuple({release_.attr("version")})}}), context});
    server.set_attr("origin", origin);
    call(server.attr("run"));
    try {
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
            // Release the interpreter lock while the Unix HTTP handler executes.
            auto* thread = PyEval_SaveThread();
            std::string reply;
            try {
                send_all(fd.get(), text);
                reply = read_api_reply(fd);
            } catch (...) {
                PyEval_RestoreThread(thread);
                throw;
            }
            PyEval_RestoreThread(thread);
            return parse_api_reply(reply, "HTTP/1.0");
        };
        const auto body = call(module("json").attr("dumps"), {values_}).str();
        require(request("GET", "/").status == 200);
        require(request("GET", "/status").status == 403);
        require(request("POST", "/install", "", "http://other.test", token, body.size()).status == 403);
        require(request("POST", "/install", "", origin, "invalid", body.size()).status == 403);
        require(request("POST", "/install", "", origin, "", body.size()).status == 403);
        const auto jobs = server.attr("jobs");
        equals(call(jobs.attr("empty")), true);
        require(request("POST", "/install", R"({"action":[]})", origin, token).status == 400);
        require(request("POST", "/install", R"({"action":"new","action":"upgrade"})", origin, token).status == 400);
        require(request("POST", "/install", body, origin, token).status == 202);
        equals(call(jobs.attr("get"), {}, {{"timeout", 2}}).attr("target").attr("name"), values_.item("db_name"));
        require(request("POST", "/install", "", origin, token, body.size()).status == 409);
        equals(call(jobs.attr("empty")), true);
        const auto status = request("GET", "/status", "", origin, token);
        require(status.status == 200);
        excludes(status.body, database_password);
    } catch (...) {
        call(server.attr("__exit__"), {none(), none(), none()});
        throw;
    }
    call(server.attr("__exit__"), {none(), none(), none()});
}
} // namespace

int main(int argc, char** argv) {
    return installer_test::run_installer_tests(argc, argv, [](const auto& root, const auto& openssl) {
        const BrowserTests tests(root, openssl);
        tests.listeners();
        tests.terminal_and_packages();
        tests.certificates();
        tests.fresh_install_and_smtp();
        tests.upgrades();
        tests.manifests();
        tests.setup_http();
    });
}
