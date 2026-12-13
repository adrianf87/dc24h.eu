#include "installer_test_support.hpp"

#include <algorithm>
#include <array>
#include <map>

namespace {
using namespace installer_test;

constexpr auto private_mode = fs::perms::owner_read | fs::perms::owner_write;
constexpr auto panel_password = "ExplicitPanelPassword2026!";
constexpr auto hub_password = "ExplicitHubOwnerPass2026!";
constexpr auto db_password = "ExplicitHubDatabasePassword2026!";
constexpr auto smtp_password = "FixtureSmtpMailboxPassword2026!";

class ConfigTests {
public:
    void load_and_summarize() const;
    void smtp_and_diagnostics() const;
    void resume() const;
    void rendered_config() const;
    void probes() const;

private:
    const Object installer_ = module("install_dc24h");
};

void ConfigTests::load_and_summarize() const {
    const TestDirectory directory("dc24h-inst-cfg");
    const auto config = directory.path / "install.conf";
    const auto node = directory.path / "node24";
    const auto chain = directory.path / "chain.pem";
    const auto key = directory.path / "key.pem";
    const auto summary = directory.path / "credentials.txt";
    fs::create_directories(node / "bin");
    write_private_file(node / "bin/node", "#!/bin/sh\necho v24.22.3\n");
    write_private_file(node / "bin/npm", "#!/bin/sh\necho 11.0.0\n");
    write_private_file(chain, "fixture");
    write_private_file(key, "fixture");
    const std::string source = "NODE_DIR=" + node.string() + "\n"
        "BUILD_JOBS=auto\nINSTALL_MISSING_PACKAGES=false\n"
        "WEBADMIN_DOMAIN=hub.example.test\nWEBADMIN_PUBLIC_IPV4=192.0.2.10\nWEBADMIN_BIND_IPV4=192.0.2.10\n"
        "WEBADMIN_PORT=2741\nWEBADMIN_TLS_FULLCHAIN=" + chain.string() + "\nWEBADMIN_TLS_PRIVATE_KEY=" + key.string() + "\n"
        "HUB_REUSE_WEBADMIN=true\nHUB_BIND_IPV4=192.0.2.10\nHUB_PORT=8615\n"
        "MARIADB_HOST=127.0.0.1\nMARIADB_PORT=3306\nMARIADB_SOCKET=/run/mysqld/mysqld.sock\n"
        "MARIADB_DATABASE=dc24heu_db\nMARIADB_RESET_EXISTING=true\nMARIADB_IMPORT_EXISTING_USERS=true\n"
        "MARIADB_HUB_USER=dc24heu_user\nMARIADB_HUB_PASSWORD=" + db_password + "\nMARIADB_ROOT_USER=root\nMARIADB_ROOT_PASSWORD=\n"
        "WEBADMIN_OWNER_LOGIN=PanelOwner\nWEBADMIN_OWNER_EMAIL=owner@example.test\nWEBADMIN_OWNER_PASSWORD=" + panel_password +
        "\nHUB_OWNER_LOGIN=HubOwner\nHUB_OWNER_CID=\nHUB_OWNER_PASSWORD=" + hub_password + "\n"
        "SMTP_HOST=mail.example.test\nSMTP_PORT=465\nSMTP_SSL=true\nSMTP_USERNAME=owner@example.test\nSMTP_PASSWORD=" +
        smtp_password + "\nCREDENTIALS_OUTPUT_FILE=" + summary.string() + "\n";
    const Patch detect(installer_, "detect_wan_ipv6", mock({{"return_value", "2001:db8::10"}}));
    const auto loader = installer_.attr("load_install_settings_from_config");
    const auto load = [&](std::string_view contents) {
        write_private_file(config, contents);
        return call(loader, {config.string(), "8"});
    };
    write_private_file(config, source);
    fs::permissions(config, fs::perms::group_read | fs::perms::others_read, fs::perm_options::add);
    const auto settings = call(loader, {config.string(), "8"});
    require(fs::status(config).permissions() == private_mode);
    equals(settings.item("jobs"), "8");
    equals(settings.item("smtp").item("SMTP_PORT"), "465");
    equals(settings.item("smtp").item("SMTP_STARTTLS"), "false");
    equals(settings.item("webadmin_owner"), "PanelOwner");
    equals(settings.item("hub_owner"), "HubOwner");
    equals(settings.item("hub").attr("port"), "8615");
    equals(settings.item("hub").attr("adc_port"), "1511");
    equals(settings.item("hub").attr("bind_ipv6"), "2001:db8::10");
    equals(settings.item("database"), "dc24heu_db");
    equals(settings.item("reset_existing_db"), true);
    equals(settings.item("import_existing_users"), true);
    require(settings.item("hub_home").is(none()) && settings.item("hub_name").is(none()));
    const auto credentials = settings.item("credentials");
    equals(credentials.item("webadmin_owner"), panel_password);
    equals(credentials.item("hub_owner"), hub_password);
    equals(credentials.item("hub_db"), db_password);
    equals(credentials.item("smtp"), smtp_password);

    {
        // Verify the requested root ownership without granting the fixture extra privileges.
        const auto ownership = mock();
        const Patch chown(installer_.attr("os"), "fchown", ownership);
        const auto saved = call(installer_.attr("write_credentials_file"), {
            settings.item("credentials_output"), call(installer_.attr("release_metadata")), settings.item("web"), settings.item("hub"),
            settings.item("db_host"), settings.item("db_port"), settings.item("db_socket"), settings.item("database"),
            settings.item("hub_user"), settings.item("webadmin_owner"), settings.item("admin_email"), settings.item("hub_owner"),
            settings.item("hub_owner_cid"), credentials, settings.item("smtp")});
        equals(saved, summary.string());
        call(ownership.attr("assert_called_once"));
        const auto args = ownership.attr("call_args").attr("args").sequence();
        require(args.size() == 3, "Expected descriptor, UID, and GID");
        equals(args[1], 0);
        equals(args[2], 0);
    }
    require(fs::status(summary).permissions() == private_mode);
    const auto body = read_file(summary);
    for (const auto* expected : {panel_password, hub_password, db_password, "adc://hub.example.test:1511",
                                "adcs://hub.example.test:8615", "SSL/TLS (direct)"}) {
        contains(body, expected);
    }
    excludes(body, smtp_password);

    const auto named = load(source + "HUB_NAME=Polska Północ\n").item("hub_name");
    equals(named, "Polska Północ");
    equals(call(installer_.attr("default_hub_home"), {named}), "/var/lib/dc24h.eu/polska-polnoc");
    equals(load(source + "HUB_HOME=/srv/dc24h/hub-one\n").item("hub_home"), "/srv/dc24h/hub-one");
    rejects([&] { load(source + "HUB_HOME=/srv/../hub-one\n"); }, "HUB_HOME");
    for (const auto* port : {"8616", "none"}) {
        equals(load(source + "HUB_ADC_PORT=" + port + "\n").item("hub").attr("adc_port"), port);
    }
    for (const auto& [port, reason] : {std::pair{"0", "HUB_ADC_PORT"}, {"3306", "HUB_ADC_PORT"},
                                      {"8615", "ADC and ADCS"}, {"2741", "HTTPS and ADC"}}) {
        rejects([&] { load(source + "HUB_ADC_PORT=" + port + "\n"); }, reason);
    }
    const auto replace = [&](std::string settings_text, std::string_view setting, std::string_view value) {
        const auto start = settings_text.find(std::string(setting) + '=') + setting.size() + 1;
        settings_text.replace(start, settings_text.find('\n', start) - start, value);
        return settings_text;
    };
    equals(load(replace(replace(source, "HUB_PORT", "1511"), "WEBADMIN_PORT", "1512")).item("hub").attr("adc_port"), "1513");
    for (const auto& [input, expected] : {std::pair{"::", "::"}, {"2001:0DB8:0:0::2", "2001:db8::2"}, {"none", ""}}) {
        const auto ip = load(source + "HUB_BIND_IPV6=" + input + "\n").item("hub").attr("bind_ipv6");
        equals(ip, *expected ? Object(expected) : none());
    }
    for (const auto* setting : {"WEBADMIN_OWNER_PASSWORD", "HUB_OWNER_PASSWORD", "MARIADB_HUB_PASSWORD"}) {
        for (const auto* value : {"", "auto"}) {
            rejects([&] { load(replace(source, setting, value)); });
        }
    }
    rejects([&] { load(replace(source, "HUB_OWNER_PASSWORD", panel_password)); });
    rejects([&] { load(replace(source, "HUB_OWNER_PASSWORD", std::string(" ") + hub_password)); });
    equals(load(replace(source, "CREDENTIALS_OUTPUT_FILE", "")).item("credentials_output"), "");
    rejects([&] { load(replace(source, "CREDENTIALS_OUTPUT_FILE", (directory.path / "invalid.json").string())); });
    rejects([&] { load(replace(source, "HUB_OWNER_LOGIN", "panelowner")); });
    const auto linked = directory.path / "linked.conf";
    fs::create_symlink(config, linked);
    rejects([&] { call(loader, {linked.string(), "8"}); });

    const auto run = mock({{"return_value", response({{"stdout", "8"}})}});
    const auto install = mock();
    const auto packages = mock();
    const auto db = mock();
    const Patch effective_uid(module("os"), "geteuid", mock({{"return_value", 0}}));
    const Patch platform(installer_, "platform_id", mock({{"return_value", "ubuntu"}}));
    const Patch command(installer_, "run", run);
    const Patch load_settings(installer_, "load_install_settings_from_config", mock({{"return_value", settings}}));
    const Patch validate_node(installer_, "validate_node_version", mock());
    const Patch install_guard(installer_, "install", install);
    const Patch package_guard(installer_, "missing_packages", packages);
    const Patch database_guard(installer_, "db_operation", db);
    call(installer_.attr("check_installer_config"), {config.string()});
    equals(run.attr("call_args").attr("args"), tuple({"nproc"}));
    for (const auto& guard : {install, packages, db}) {
        call(guard.attr("assert_not_called"));
    }
}

void ConfigTests::smtp_and_diagnostics() const {
    const auto smtp = installer_.attr("smtp_settings");
    equals(call(smtp, {dict()}), tuple({"465", "false"}));
    equals(call(smtp, {dict({{"SMTP_SSL", "false"}})}), tuple({"587", "true"}));
    equals(call(smtp, {dict({{"SMTP_STARTTLS", "true"}})}), tuple({"587", "true"}));
    equals(call(smtp, {dict({{"SMTP_SSL", "true"}, {"SMTP_STARTTLS", "false"}, {"SMTP_PORT", "2465"}})}),
           tuple({"2465", "false"}));
    for (const auto& config : {dict({{"SMTP_SSL", "true"}, {"SMTP_STARTTLS", "true"}}),
                               dict({{"SMTP_SSL", "false"}, {"SMTP_STARTTLS", "false"}}),
                               dict({{"SMTP_PORT", "0"}})}) {
        rejects([&] { call(smtp, {config}); });
    }

    const TestDirectory directory("dc24h-inst-diagnostics");
    const auto config = directory.path / "configuration";
    const auto parse = installer_.attr("parse_config_file");
    write_private_file(config, "SMTP_PASSWORD=private\xff\n");
    rejects([&] { call(parse, {path(config)}); }, "valid UTF-8");
    const auto redact = [](auto action, std::string_view hidden) {
        try {
            action();
        } catch (const PythonError& error) {
            excludes(error.what(), hidden);
            return;
        }
        require(false, "Invalid installer value was accepted");
    };
    write_private_file(config, "SecretAccidentallyUsedAsKey=secret\n");
    redact([&] { call(parse, {path(config)}); }, "SecretAccidentallyUsedAsKey");
    redact([&] { call(installer_.attr("parse_bool"), {"SecretMistakenForBoolean", "SMTP_SSL"}); },
           "SecretMistakenForBoolean");
}

void ConfigTests::resume() const {
    const auto legacy = dict({{"plan", dict({{"hub", dict({{"port", "8615"}})}})}, {"id", "existing"}});
    const auto hub = dict({{"port", "8615"}, {"adc_port", "1511"}, {"bind_ipv6", "2001:db8::10"}});
    const auto plan = dict({{"hub", hub}});
    const auto expected = dict({{"plan", plan}, {"id", "existing"}});
    const auto json = module("json");
    const auto encoded = [&](const Object& record) { return bytes(call(json.attr("dumps"), {record}).str()); };
    const auto read = mock({{"return_value", encoded(legacy)}});
    const auto publish = mock();
    const Patch skip_directory(installer_, "directory", mock());
    const Patch skip_unit(installer_.attr("os").attr("path"), "lexists", mock({{"return_value", false}}));
    const Patch run(installer_, "run", mock({{"return_value", response({{"stdout", "LoadState=not-found\nActiveState=inactive\nDropInPaths=\n"}})}}));
    const Patch reader(installer_, "read_owned", read);
    const Patch writer(installer_, "publish", publish);
    const auto record = installer_.attr("installation_record");
    equals(call(record, {plan}), expected);
    equals(call(json.attr("loads"), {publish.attr("call_args").attr("args").item(1)}), expected);
    read.set_attr("return_value", encoded(expected));
    for (const auto& [field, value] : {std::pair{"adc_port", "1512"}, {"bind_ipv6", "2001:db8::20"}}) {
        rejects([&] { call(record, {dict({{"hub", copy(hub, {{field, value}})}})}); }, std::string("hub.") + field);
    }
    equals(call(installer_.attr("plan_with_added_listeners"), {dict({{"hub", copy(hub, {{"bind_ipv6", none()}})}}), hub}), plan);

    const auto saved = dict({{"webadmin", dict({{"domain", "hub.example.test"}, {"port", "27724"}})},
                             {"database", "dc24heu_db"}});
    const auto current = dict({{"webadmin", dict({{"domain", "hub.example.test"}, {"port", "2741"}})},
                               {"database", "dc24heu_db"}, {"webadmin_owner", "PanelOwner"}});
    const auto diff = call(installer_.attr("describe_plan_diff"), {saved, current}).sequence();
    std::vector<std::string> lines;
    for (const auto& line : diff) {
        lines.push_back(line.str());
    }
    require(std::find(lines.begin(), lines.end(), "webadmin.port: '27724' -> '2741'") != lines.end());
    require(std::find(lines.begin(), lines.end(), "webadmin_owner: None -> 'PanelOwner'") != lines.end());
}

void ConfigTests::rendered_config() const {
    const auto publish = mock();
    const auto run = mock({{"return_value", response({{"stdout", ""}})}});
    const Patch identity(installer_, "hub_identity", mock({{"return_value", tuple({1000, 1000})}}));
    const Patch command(installer_, "run", run);
    const Patch writer(installer_, "publish", publish);
    const Patch directories(installer_, "directory", mock());
    const auto read = mock({{"return_value", bytes("Existing hub\n")}});
    const Patch reader(installer_, "read_owned", read);
    const auto install = installer_.attr("install_hub");
    const auto endpoint = installer_.attr("HubEndpoint");
    const auto published = [&](std::string_view filename) {
        for (const auto& entry : publish.attr("call_args_list").sequence()) {
            const auto args = entry.attr("args");
            if (args.item(0).attr("name").equal(filename)) {
                return args;
            }
        }
        throw std::runtime_error("Missing published fixture: " + std::string(filename));
    };
    struct Case { const char* adc; const char* adcs; const char* ipv6; bool capability; };
    for (const auto& test : {Case{"1511", "1512", nullptr, false}, {"1511", "1512", "2001:db8::10", false},
                            {"611", "1512", "::", true}, {"1511", "612", nullptr, true}, {"none", "1512", "::1", false}}) {
        call(publish.attr("reset_mock"));
        const auto hub = call(endpoint, {"hub.example", "198.51.100.10", "192.0.2.10", test.adcs, "/tls/chain.pem",
                                        "/tls/key.pem", test.adc, test.ipv6 ? Object(test.ipv6) : none()});
        call(install, {hub, "dc24h", "dc24h_hub", "localhost", "3306", "/run/mysqld/mysqld.sock"});
        const auto config = published("dc24h.ini").item(1).str();
        const auto unit = published("dc24h.eu.service").item(1).str();
        std::string plain = "listen = none\n";
        if (std::string_view(test.adc) != "none") {
            plain = std::string("listen = 192.0.2.10:") + test.adc + '\n';
            if (test.ipv6) {
                plain += std::string("listen = [") + test.ipv6 + "]:" + test.adc + '\n';
            }
        }
        auto secure = std::string("adcs_listen = 192.0.2.10:") + test.adcs + '\n';
        if (test.ipv6) {
            secure += std::string("adcs_listen = [") + test.ipv6 + "]:" + test.adcs + '\n';
        }
        require(config.starts_with("[network]\n" + plain + secure + '\n'), "Unexpected listener configuration");
        contains(config, "require_tls = on");
        contains(config, "certificate = /run/dc24h-stage3-api/adcs-chain.pem");
        contains(unit, std::string("Environment=DC24H_HUB_BIND_LOW_PORT=") + (test.capability ? "yes\n" : "no\n"));
        const auto limits = unit.find("CapabilityBoundingSet=");
        require(limits != unit.npos);
        const auto line = unit.substr(limits, unit.find('\n', limits) - limits);
        require((line.find("CAP_NET_BIND_SERVICE") != line.npos) == test.capability);
    }

    const std::string home = "/home/services/dc24h";
    call(publish.attr("reset_mock"));
    call(run.attr("reset_mock"));
    read.set_attr("return_value", none());
    const auto hub = call(endpoint, {"hub.example", "198.51.100.10", "192.0.2.10", "1512", "/tls/chain.pem", "/tls/key.pem", "1511"});
    call(install, {hub, "dc24h", "dc24h_hub", "localhost", "3306", "/run/mysqld/mysqld.sock"},
         {{"hub_home", home}, {"hub_name", "Polska"}});
    equals(published("motd"), tuple({path(home + "/hub/motd"), bytes(""), 0644}));
    equals(published("hub-profile.ini"), tuple({path(home + "/hub/state/hub-profile.ini"),
        bytes("name=Polska\ndescription=Direct Connect hub\ntopic=\n")}));
    equals(published("hublist.ini").item(0), path(home + "/hub/state/hublist.ini"));
    const auto hublist = published("hublist.ini").item(1).str();
    contains(hublist, "enabled = off");
    contains(hublist, "address = adcs://hub.example:1512");
    equals(published("dc24h.ini").item(0), path(home + "/hub/dc24h.ini"));
    const auto config = published("dc24h.ini").item(1).str();
    contains(config, "motd_file = motd");
    contains(config, "profile_file = " + home + "/hub/state/hub-profile.ini");
    contains(config, "settings_file = " + home + "/hub/state/hublist.ini");
    contains(config, "token_file = " + home + "/hub/state/api.token");
    const auto unit = published("dc24h.eu.service").item(1).str();
    contains(unit, "Environment=DC24H_HUB_HOME=" + home + '\n');
    contains(unit, "EnvironmentFile=" + home + "/webadmin/private/stage4-activation.env\n");
    contains(unit, "ReadWritePaths=" + home + "/hub/state " + home + "/webadmin/auth " + home + "/webadmin/mail " + home + "/logs\n");
    contains(unit, "ProtectHome=tmpfs\nBindPaths=" + home + '\n');
    const auto checks = run.attr("call_args_list").sequence();
    require(checks.size() >= 2);
    const auto check_arguments = checks[checks.size() - 2].attr("args").sequence();
    require(std::any_of(check_arguments.begin(), check_arguments.end(),
                        [&](const auto& argument) { return argument.equal(home + "/hub/dc24h.ini"); }));

    const std::string managed_home = "/var/lib/dc24h.eu/test";
    const auto managed_key = managed_home + "/ssl/hub/current/privkey.pem";
    const auto managed = call(endpoint, {"hub.example", "198.51.100.10", "192.0.2.10", "1512",
        managed_home + "/ssl/hub/current/fullchain.pem", managed_key, "1511"});
    call(publish.attr("reset_mock"));
    read.set_attr("side_effect", tuple({bytes("MOTD:\n   Welcome\n"), none(), bytes("Europa Północ\n"), none()}));
    call(install, {managed, "dc24h", "dc24h_hub", "localhost", "3306", "/run/mysqld/mysqld.sock"},
        {{"hub_home", managed_home}, {"hub_name", "Polska"}});
    const auto migrated = publish.attr("call_args_list").sequence();
    std::map<std::string, std::string> files;
    for (const auto& entry : migrated) {
        const auto args = entry.attr("args");
        files.emplace(args.item(0).attr("name").str(), args.item(1).str());
    }
    require(files.at("hub-profile.ini").starts_with("name=Europa Północ\n"));
    require(files.at("motd") == "MOTD:\n   Welcome\n");
    contains(files.at("dc24h.eu.service"), "Environment=DC24H_MANAGED_CERTIFICATES=yes");
    contains(files.at("dc24h.eu.service"), "LoadCredential=adcs-key.pem:" + managed_key);
    contains(files.at("dc24h.eu.service"), " " + managed_home + "/ssl " + managed_home + "/logs\n");
}

void ConfigTests::probes() const {
    const auto socket = installer_.attr("socket");
    const auto web = call(installer_.attr("Endpoint"), {"web.example", "198.51.100.10", "192.0.2.10", "7178", "/chain", "/key"});
    const auto hub = call(installer_.attr("HubEndpoint"), {"hub.example", "198.51.100.10", "192.0.2.10", "1512",
        "/chain", "/key", "1511", "2001:db8::10"});
    const auto ipv4 = mock({{"return_value", tuple({"192.0.2.10"})}});
    const auto ipv6 = mock({{"return_value", tuple({"2001:db8::10"})}});
    const Patch v4(installer_, "assigned_ipv4_addresses", ipv4);
    const Patch v6(installer_, "assigned_ipv6_addresses", ipv6);
    const auto build_mock = module("unittest.mock");
    const auto socket_factory = call(build_mock.attr("MagicMock"));
    const auto probe = socket_factory.attr("return_value").attr("__enter__").attr("return_value");
    {
        const Patch command(installer_, "run", mock({{"return_value", response({{"stdout", bytes("DNS:hub.example")}})}}));
        const Patch factory(socket, "socket", socket_factory);
        const auto verify = installer_.attr("verify_endpoints");
        call(verify, {web, hub});
        const auto calls = socket_factory.attr("call_args_list").sequence();
        require(calls.size() == 5);
        for (std::size_t index = 0; index < calls.size(); ++index) {
            equals(calls[index].attr("args"),
                   tuple({socket.attr(index < 3 ? "AF_INET" : "AF_INET6"), socket.attr("SOCK_STREAM")}));
        }
        const auto options = probe.attr("setsockopt").attr("call_args_list").sequence();
        const auto reuse = tuple({socket.attr("SOL_SOCKET"), socket.attr("SO_REUSEADDR"), 1});
        const auto ipv6_only = tuple({socket.attr("IPPROTO_IPV6"), socket.attr("IPV6_V6ONLY"), 1});
        const std::array expected_options{reuse, reuse, reuse, reuse, ipv6_only, reuse, ipv6_only};
        require(options.size() == expected_options.size());
        for (std::size_t index = 0; index < options.size(); ++index) {
            equals(options[index].attr("args"), expected_options[index]);
        }
        const auto binds = probe.attr("bind").attr("call_args_list").sequence();
        const std::pair<const char*, int> endpoints[] = {
            {"192.0.2.10", 7178}, {"192.0.2.10", 1512}, {"192.0.2.10", 1511}, {"2001:db8::10", 1512}, {"2001:db8::10", 1511}
        };
        require(binds.size() == std::size(endpoints));
        for (std::size_t index = 0; index < binds.size(); ++index) {
            equals(binds[index].attr("args"), tuple({tuple({endpoints[index].first, endpoints[index].second})}));
        }
        const auto error = call(module("builtins").attr("OSError"));
        probe.attr("bind").set_attr("side_effect", tuple({none(), none(), none(), none(), error}));
        rejects([&] { call(verify, {web, hub}); }, "ADC listener [2001:db8::10]:1511 is unavailable");
    }
    call(ipv6.attr("reset_mock"));
    ipv6.set_attr("return_value", tuple({"2001:db8::1", "2001:db8::2"}));
    const auto route = mock({{"return_value", "2001:db8::2"}});
    const Patch routing(installer_, "route_source_address", route);
    const auto resolve = installer_.attr("resolve_bind_ipv6");
    equals(call(resolve, {"auto"}), "2001:db8::2");
    call(ipv6.attr("assert_called_once_with"), {"scope", "global", "up", "-tentative", "-dadfailed", "-deprecated", "-temporary"});
    route.set_attr("return_value", none());
    equals(call(resolve, {"auto"}), "2001:db8::1");
    ipv6.set_attr("return_value", tuple({}));
    equals(call(resolve, {"auto"}), none());
    for (const auto* invalid : {"127.0.0.1", "::ffff:192.0.2.1", "fe80::1%eth0", "fe80::1", "ff02::1", "[::1]", "hub.example"}) {
        rejects([&] { call(resolve, {invalid}); }, "HUB_BIND_IPV6");
    }
    ipv4.set_attr("return_value", tuple({"127.0.0.1", "192.0.2.10"}));
    for (const auto* value : {"auto", "wan", "0.0.0.0", ""}) {
        equals(call(installer_.attr("resolve_bind_ipv4"), {value, "192.0.2.10", "WEBADMIN_BIND_IPV4"}), "192.0.2.10");
    }
    equals(call(installer_.attr("detect_wan_ipv4"), {"192.0.2.10"}), "192.0.2.10");
}
} // namespace

int main(int argc, char** argv) {
    return installer_test::run_installer_tests(argc, argv, [](const auto&, const auto&) {
        const ConfigTests tests;
        tests.load_and_summarize();
        tests.smtp_and_diagnostics();
        tests.resume();
        tests.rendered_config();
        tests.probes();
    });
}
