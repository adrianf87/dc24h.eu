#include "beta_test_support.hpp"
#include "deployment.hpp"
#include "hub_config.hpp"
#include "release.hpp"
#include "support.hpp"
#include "dc24h/text/configuration_text.hpp"

#include <algorithm>
#include <array>
#include <unistd.h>

namespace {
using namespace beta_test;
using dc24h::installer::Endpoint;
using dc24h::installer::HubEndpoint;
using dc24h::installer::InstallSettings;
using dc24h::installer::load_install_settings;
using dc24h::installer::parse_config_file;

constexpr auto private_mode = fs::perms::owner_read | fs::perms::owner_write;
constexpr auto panel_password = "ExplicitPanelPassword2026!";
constexpr auto hub_password = "ExplicitHubOwnerPass2026!";
constexpr auto adc_password = "ExplicitHubAdcsPass2026!";
constexpr auto db_password = "ExplicitHubDatabasePassword2026!";
constexpr auto smtp_password = "FixtureSmtpMailboxPassword2026!";

class ConfigFixture {
public:
    ConfigFixture() {
        const auto node = directory.path / "node24";
        const auto chain = directory.path / "chain.pem";
        const auto key = directory.path / "key.pem";
        fs::create_directories(node / "bin");
        write_private_file(node / "bin/node", "#!/bin/sh\necho v24.22.3\n");
        fs::permissions(node / "bin/node", fs::perms::owner_exec, fs::perm_options::add);
        write_private_file(node / "bin/npm", "#!/bin/sh\necho 11.0.0\n");
        write_private_file(chain, "fixture");
        write_private_file(key, "fixture");
        source = "NODE_DIR=" + node.string() + "\n"
            "BUILD_JOBS=auto\nINSTALL_MISSING_PACKAGES=false\n"
            "WEBADMIN_DOMAIN=hub.example.test\nWEBADMIN_PUBLIC_IPV4=192.0.2.10\nWEBADMIN_BIND_IPV4=192.0.2.10\n"
            "WEBADMIN_PORT=2741\nWEBADMIN_TLS_FULLCHAIN=" + chain.string() + "\nWEBADMIN_TLS_PRIVATE_KEY=" + key.string() + "\n"
            "HUB_REUSE_WEBADMIN=true\nHUB_BIND_IPV4=192.0.2.10\nHUB_PORT=8615\nHUB_BIND_IPV6=2001:db8::10\n"
            "MARIADB_HOST=127.0.0.1\nMARIADB_PORT=3306\nMARIADB_SOCKET=/run/mysqld/mysqld.sock\n"
            "MARIADB_DATABASE=dc24heu_db\nMARIADB_RESET_EXISTING=true\nMARIADB_IMPORT_EXISTING_USERS=true\n"
            "MARIADB_HUB_USER=dc24heu_user\nMARIADB_HUB_PASSWORD=" + db_password +
            "\nMARIADB_ROOT_USER=root\nMARIADB_ROOT_PASSWORD=\n"
            "WEBADMIN_OWNER_LOGIN=PanelOwner\nWEBADMIN_OWNER_EMAIL=owner@example.test\nWEBADMIN_OWNER_PASSWORD=" + panel_password +
            "\nHUB_OWNER_LOGIN=HubOwner\nHUB_OWNER_CID=\nHUB_OWNER_PASSWORD=" + hub_password + "\n"
            "SMTP_HOST=mail.example.test\nSMTP_PORT=465\nSMTP_SSL=true\nSMTP_USERNAME=owner@example.test\nSMTP_PASSWORD=" +
            smtp_password + "\nCREDENTIALS_OUTPUT_FILE=" + summary.string() + "\n";
    }

    InstallSettings load(std::string_view contents) const {
        write_private_file(config, contents);
        return load_install_settings(parse_config_file(config), "8");
    }

    std::string with(std::string_view key, std::string_view value) const {
        auto updated = source;
        const auto start = updated.find(std::string(key) + '=') + key.size() + 1;
        updated.replace(start, updated.find('\n', start) - start, value);
        return updated;
    }

    TestDirectory directory{"dc24h-native-config"};
    fs::path config = directory.path / "installer.conf";
    fs::path summary = directory.path / "credentials.txt";
    std::string source;
};

void config_and_summary(const fs::path& source, const fs::path& installer) {
    ConfigFixture fixture;
    write_private_file(fixture.config, fixture.source);
    fs::permissions(fixture.config, fs::perms::group_read | fs::perms::others_read, fs::perm_options::add);
    const auto settings = load_install_settings(parse_config_file(fixture.config), "8");
    require(fs::status(fixture.config).permissions() == private_mode);
    require(settings.jobs == "8" && settings.smtp.at("SMTP_PORT") == "465" && settings.smtp.at("SMTP_STARTTLS") == "false");
    require(settings.web_scheme == "https");
    require(settings.webadmin_owner == "PanelOwner" && settings.hub_owner == "HubOwner");
    require(settings.hub.port == "8615" && settings.hub.adc_port == "1511" && settings.hub.bind_ipv6 == "2001:db8::10");
    require(settings.db.name == "dc24heu_db" && settings.reset_database && settings.import_existing_users);
    require(!settings.hub_home && settings.hub_name.empty());
    require(settings.webadmin_password == panel_password && settings.hub_owner_password == hub_password &&
        settings.db.password == db_password && settings.smtp_password == smtp_password);
    dc24h::installer::write_credentials_file(dc24h::installer::release_metadata(source), settings, ::geteuid(), ::getegid());
    require(fs::status(fixture.summary).permissions() == private_mode);
    const auto body = read_file(fixture.summary);
    for (const auto* expected : {panel_password, hub_password, db_password, "adc://hub.example.test:1511",
                                "adcs://hub.example.test:8615", "SSL/TLS (direct)"}) {
        require(body.find(expected) != body.npos);
    }
    require(body.find(smtp_password) == body.npos);

    const auto plain = fixture.load(fixture.with("WEBADMIN_PORT", "") + "WEBADMIN_HTTPS=false\n" +
        "HUB_TLS_FULLCHAIN=" + settings.hub.fullchain + "\nHUB_TLS_PRIVATE_KEY=" + settings.hub.private_key + '\n');
    require(plain.web_scheme == "http" && plain.web.port == "80" && plain.web.fullchain.empty() && plain.web.private_key.empty());
    require(plain.hub.fullchain == settings.hub.fullchain && plain.hub.private_key == settings.hub.private_key &&
            plain.hub.adc_port == settings.hub.adc_port && plain.hub.port == settings.hub.port);
    const auto plan = dc24h::installer::installation_plan(plain);
    require(plan.at("webadmin").at("scheme") == "http");
    auto legacy_plan = dc24h::installer::installation_plan(settings);
    legacy_plan["webadmin"].erase("scheme");
    require(dc24h::installer::plan_with_added_listeners(legacy_plan, legacy_plan.at("hub")) ==
            dc24h::installer::installation_plan(settings));

    require(fixture.load(fixture.source + "HUB_NAME=Polska Północ\n").hub_name == "Polska Północ");
    require(dc24h::installer::default_hub_home("Polska Północ") == "/var/lib/dc24h.eu/polska-polnoc");
    require(fixture.load(fixture.source + "HUB_HOME=/srv/dc24h/hub-one\n").hub_home == "/srv/dc24h/hub-one");
    rejects([&] { (void)fixture.load(fixture.source + "HUB_HOME=/srv/../hub-one\n"); }, "HUB_HOME");
    for (const std::string number : {"8616", "none"}) {
        require(fixture.load(fixture.source + "HUB_ADC_PORT=" + number + '\n').hub.adc_port == number);
    }
    for (const auto& [number, reason] : {std::pair{"0", "HUB_ADC_PORT"}, {"3306", "HUB_ADC_PORT"},
                                        {"8615", "ADC and ADCS"}, {"2741", "WebAdmin and ADC"}}) {
        rejects([&] { (void)fixture.load(fixture.source + "HUB_ADC_PORT=" + number + '\n'); }, reason);
    }
    require(dc24h::installer::default_adc_port("1511", "1512") == "1513");
    for (const auto& [value, expected] : {std::pair{"::", "::"}, {"2001:0DB8:0:0::2", "2001:db8::2"}, {"none", ""}}) {
        const auto config = fixture.load(fixture.with("HUB_BIND_IPV6", value));
        require(config.hub.bind_ipv6.value_or("") == expected);
    }
    for (const auto* setting : {"WEBADMIN_OWNER_PASSWORD", "HUB_OWNER_PASSWORD", "MARIADB_HUB_PASSWORD"}) {
        for (const auto* value : {"", "auto"}) {
            rejects([&] { (void)fixture.load(fixture.with(setting, value)); }, setting);
        }
    }
    rejects([&] { (void)fixture.load(fixture.with("HUB_OWNER_PASSWORD", panel_password)); }, "distinct");
    const auto mapped = fixture.with("HUB_OWNER_CID", "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCDEFA");
    rejects([&] { (void)fixture.load(mapped); }, "HUB_OWNER_ADC_PASSWORD");
    rejects([&] { (void)fixture.load(mapped + "HUB_OWNER_ADC_PASSWORD=" + hub_password + "\n"); }, "distinct");
    require(fixture.load(mapped + "HUB_OWNER_ADC_PASSWORD=" + adc_password + "\n").hub_owner_adc_password == adc_password);
    rejects([&] { (void)fixture.load(fixture.with("HUB_OWNER_PASSWORD", std::string(" ") + hub_password)); }, "whitespace");
    require(fixture.load(fixture.with("CREDENTIALS_OUTPUT_FILE", "")).credentials_output.empty());
    rejects([&] { (void)fixture.load(fixture.with("CREDENTIALS_OUTPUT_FILE", "/tmp/invalid.json")); }, "CREDENTIALS_OUTPUT_FILE");
    rejects([&] { (void)fixture.load(fixture.with("HUB_OWNER_LOGIN", "panelowner")); }, "HUB_OWNER_LOGIN");
    const auto linked = fixture.directory.path / "linked.conf";
    fs::create_symlink(fixture.config, linked);
    rejects([&] { (void)parse_config_file(linked); }, "Cannot open installer config");

    const auto help = command({installer, "--help"});
    require(help.status == 0 && help.output.find("--upgrade-scratch-socket") != help.output.npos);
    require(command({installer, "--check-config"}).status != 0);
    require(command({installer, "--terminal", "--setup-port", "7179"}).status != 0);
    require(command({installer, "--config", fixture.config, "--reset-install", "--upgrade"}).status != 0);
    if (::geteuid() == 0) {
        write_private_file(fixture.config, fixture.source);
        const auto checked = command({installer, "--source", source, "--config", fixture.config, "--check-config"});
        require(checked.status == 0 && checked.output.find("configuration valid") != checked.output.npos &&
                checked.output.find("no reset was performed") != checked.output.npos, checked.output);
    }
}

void smtp_and_diagnostics() {
    using dc24h::installer::smtp_settings;
    using dc24h::installer::Fields;
    require(smtp_settings({}) == Fields{{"SMTP_PORT", "465"}, {"SMTP_STARTTLS", "false"}});
    require(smtp_settings({{"SMTP_SSL", "false"}}) == Fields{{"SMTP_PORT", "587"}, {"SMTP_STARTTLS", "true"}});
    require(smtp_settings({{"SMTP_STARTTLS", "true"}}).at("SMTP_PORT") == "587");
    require(smtp_settings({{"SMTP_SSL", "true"}, {"SMTP_STARTTLS", "false"}, {"SMTP_PORT", "2465"}}).at("SMTP_PORT") == "2465");
    for (const auto& bad : {Fields{{"SMTP_SSL", "true"}, {"SMTP_STARTTLS", "true"}},
                          Fields{{"SMTP_SSL", "false"}, {"SMTP_STARTTLS", "false"}}, Fields{{"SMTP_PORT", "0"}}}) {
        rejects([&] { (void)smtp_settings(bad); });
    }
    ConfigFixture fixture;
    rejects([&] { (void)fixture.load("SMTP_PASSWORD=private\xff\n"); }, "valid UTF-8");
    rejects([&] { (void)fixture.load(fixture.source + "HUB_PORT=1512\n"); }, "Duplicate configuration key");
    const auto redact = [](const auto& test, std::string_view hidden) {
        try {
            test();
        } catch (const std::exception& error) {
            require(std::string_view(error.what()).find(hidden) == std::string_view::npos);
            return;
        }
        require(false, "Invalid installer value was accepted");
    };
    redact([&] { (void)fixture.load("SecretAccidentallyUsedAsKey=secret\n"); }, "SecretAccidentallyUsedAsKey");
    redact([] { (void)dc24h::installer::parse_bool("SecretMistakenForBoolean", "SMTP_SSL"); }, "SecretMistakenForBoolean");
}

void resume() {
    using dc24h::installer::plan_with_added_listeners;
    const Json legacy{{"hub", {{"port", "8615"}}}};
    const Json plan{{"hub", {{"port", "8615"}, {"adc_port", "1511"}, {"bind_ipv6", "2001:db8::10"}}}};
    require(plan_with_added_listeners(legacy, plan.at("hub")) == plan);
    auto previous = plan;
    previous["hub"]["bind_ipv6"] = nullptr;
    require(plan_with_added_listeners(previous, plan.at("hub")) == plan);
    previous["hub"]["adc_port"] = "1512";
    previous["hub"]["bind_ipv6"] = "2001:db8::20";
    require(plan_with_added_listeners(previous, plan.at("hub")) == previous);
    const auto differences = dc24h::installer::describe_plan_diff(previous, plan);
    require(differences.size() == 2 && differences[0].starts_with("hub.adc_port") && differences[1].starts_with("hub.bind_ipv6"));

    const auto record = dc24h::installer::new_installation_record(plan);
    dc24h::installer::validate_installation_record(record);
    require(record.at("plan") == plan && record.at("id") != record.at("hub_token"));
    require(dc24h::installer::new_installation_record(plan).at("id") != record.at("id"));
}

void rendered_config(const fs::path& source) {
    const auto render = [&](const HubEndpoint& hub, const Json& home = nullptr) {
        return dc24h::installer::render_hub_config({{"source", source.string()}, {"home", home}, {"hub", hub},
            {"database", "dc24h"}, {"user", "dc24h_hub"}, {"db_host", "localhost"}, {"db_port", "3306"},
            {"db_socket", "/run/mysqld/mysqld.sock"}, {"trusted_certificate", true}});
    };
    struct Case { const char* adc; const char* adcs; const char* ipv6; bool capability; };
    for (const auto& test : {Case{"1511", "1512", nullptr, false}, {"1511", "1512", "2001:db8::10", false},
                            {"611", "1512", "::", true}, {"1511", "612", nullptr, true}, {"none", "1512", "::1", false}}) {
        const HubEndpoint hub{{"hub.example", "198.51.100.10", "192.0.2.10", test.adcs, "/tls/chain.pem", "/tls/key.pem"},
            test.adc, test.ipv6 ? std::optional<std::string>(test.ipv6) : std::nullopt};
        const auto rendered = render(hub);
        const auto& config = rendered.at("config").get_ref<const std::string&>();
        const auto& unit = rendered.at("unit").get_ref<const std::string&>();
        std::string plain = "listen = none\n";
        if (hub.adc_port != "none") {
            plain = "listen = 192.0.2.10:" + hub.adc_port + '\n';
            if (hub.bind_ipv6) {
                plain += "listen = [" + *hub.bind_ipv6 + "]:" + hub.adc_port + '\n';
            }
        }
        auto secure = "adcs_listen = 192.0.2.10:" + hub.port + '\n';
        if (hub.bind_ipv6) {
            secure += "adcs_listen = [" + *hub.bind_ipv6 + "]:" + hub.port + '\n';
        }
        require(config.starts_with("[network]\n" + plain + secure + '\n'));
        require(config.find("certificate = /run/dc24h-stage3-api/adcs-chain.pem") != config.npos);
        require(unit.find("\nLimitNOFILE=131072:524288\n") != unit.npos, "Rendered hub unit lacks descriptor headroom");
        require(unit.find(std::string("Environment=DC24H_HUB_BIND_LOW_PORT=") + (test.capability ? "yes\n" : "no\n")) != unit.npos);
        const auto capability = unit.find("CapabilityBoundingSet=");
        require(capability != unit.npos);
        require((unit.substr(capability, unit.find('\n', capability) - capability).find("CAP_NET_BIND_SERVICE") != unit.npos) ==
                test.capability);
    }
    const std::string home = "/home/services/dc24h";
    const auto key = home + "/ssl/hub/current/privkey.pem";
    const HubEndpoint managed{{"hub.example", "198.51.100.10", "192.0.2.10", "1512", home + "/ssl/hub/current/fullchain.pem",
                               key}, "1511", std::nullopt};
    const auto rendered = render(managed, home);
    const auto config = rendered.at("config").get<std::string>();
    const auto unit = rendered.at("unit").get<std::string>();
    for (const auto& line : {std::string("motd_file = motd"), "profile_file = " + home + "/hub/state/hub-profile.ini",
                            "settings_file = " + home + "/hub/state/hublist.ini", "token_file = " + home + "/hub/state/api.token"}) {
        require(config.find(line) != config.npos);
    }
    for (const auto& line : {"Environment=DC24H_HUB_HOME=" + home, "ProtectHome=tmpfs\nBindPaths=" + home,
                            "LoadCredential=adcs-key.pem:" + key, " " + home + "/ssl " + home + "/logs\n"}) {
        require(unit.find(line) != unit.npos, line);
    }
    require(unit.find("Environment=DC24H_MANAGED_CERTIFICATES=yes") != unit.npos);

    const std::string previous = "\xEF\xBB\xBF[ network ]\r\n"
        "# Operator limits\r\nlisten = 192.0.2.10:1500\r\n"
        "  max_connections = 48\r\n[network]\r\nadcs_listen = 192.0.2.10:1501\r\nidle_timeout = 60\r\n"
        "[database]\n host = localhost\nport = 3306\nread_timeout = 10\n"
        "[hub]\nname_file = hub-name.txt\nbot_nickname = Relay\n"
        "[authentication]\nmax_accounts = 2048\n"
        "[logging]\nlevel = warning\n[general]\nlanguage = pl";
    const auto merged = dc24h::installer::merge_hub_config(previous, config);
    require(merged.starts_with("\xEF\xBB\xBF[ network ]\r\nlisten = 192.0.2.10:1511\r\n"
                               "adcs_listen = 192.0.2.10:1512\r\n"));
    for (const auto* setting : {"# Operator limits\r\n", "  max_connections = 48\r\n", "idle_timeout = 60\r\n",
                                "read_timeout = 10\n", "bot_nickname = Relay\n", "max_accounts = 2048\n",
                                "level = warning\n", "language = pl\n"}) {
        require(merged.find(setting) != merged.npos, setting);
    }
    for (const auto* superseded : {"192.0.2.10:1500", "192.0.2.10:1501", "host = localhost", "port = 3306", "name_file"}) {
        require(merged.find(superseded) == merged.npos, superseded);
    }
    require(dc24h::installer::merge_hub_config(merged, config) == merged, "Repeated upgrade altered merged settings");
    for (const auto* invalid : {"127.0.0.1", "::ffff:192.0.2.1", "fe80::1%eth0", "fe80::1", "ff02::1", "[::1]", "hub.example"}) {
        rejects([&] { (void)dc24h::installer::resolve_bind_ipv6(invalid); }, "HUB_BIND_IPV6");
    }
}
} // namespace

void language_catalog_merge(const fs::path& source) {
    const auto shipped = read_file(source / "languages/pl/messages.tsv");
    require(shipped.find("CTM recipient unavailable\t") != std::string::npos, "Shipped PL catalog lacks CTM text");
    const std::string previous =
        "# Hub message catalog. Each row has an English source, a tab, and the localized text.\n"
        "Welcome <user-login> to <hub-name>\tWitaj, <user-login>, na hubie <hub-name>\n"
        "Status recipient unavailable\tWłasny odbiorca statusu\n"
        "Custom administrator key\tWłasny wpis\n";
    const auto merged = dc24h::installer::merge_language_catalog(previous, shipped);
    require(merged.starts_with(previous), "Administrator catalog lines were rewritten");
    require(merged.find("Status recipient unavailable\tWłasny odbiorca statusu\n") != std::string::npos,
            "Administrator translation was replaced");
    require(merged.find("Custom administrator key\tWłasny wpis\n") != std::string::npos,
            "Administrator catalog key was dropped");
    require(merged.find("CTM recipient unavailable\tOdbiorca CTM jest niedostępny\n") != std::string::npos,
            "Upgrade merge omitted a missing shipped key");
    require(merged.find("Connection operation not permitted\tOperacja połączenia jest niedozwolona\n") != std::string::npos,
            "Upgrade merge omitted a permission refusal");
    require(dc24h::installer::merge_language_catalog(shipped, shipped) == shipped,
            "Unchanged shipped catalog was rewritten");
    const std::string bom = "\xEF\xBB\xBF";
    const auto custom = bom + "Welcome\tWłasne powitanie\r\nStatus\tWłasny status";
    const auto stock = bom + "Welcome\tPowitanie\nGoodbye\tDo widzenia\n";
    const auto updated = custom + "\r\nGoodbye\tDo widzenia\r\n";
    require(dc24h::installer::merge_language_catalog(custom, stock) == updated,
            "Upgrade duplicated the first key or changed the catalog format");
    require(dc24h::installer::merge_language_catalog(updated, stock) == updated,
            "Catalog upgrade must be idempotent");
    require(dc24h::installer::merge_language_catalog(custom, "Status\tStatus\n") == custom,
            "A catalog with no missing keys need not gain a final newline");
    require(dc24h::installer::merge_language_catalog(bom, stock) == stock,
            "Upgrade must preserve a leading BOM without inserting another one");

    const std::string fitted = "\r\nA\tB\r\n";
    const std::string last_line = "\r\nKeep\tCustom";
    auto almost_full = bom + "# Existing catalog\r\n#";
    almost_full.resize(dc24h::text::max_configuration_file_bytes - fitted.size() - last_line.size(), 'x');
    almost_full += last_line;
    const std::string new_messages = "Longer message\tTranslation\nA\tB\nC\tD\n";
    const auto at_limit = dc24h::installer::merge_language_catalog(almost_full, new_messages);
    require(at_limit == almost_full + fitted,
            "Upgrade exceeded the runtime catalog limit or missed a translation that fit");
    require(dc24h::installer::merge_language_catalog(at_limit, new_messages) == at_limit,
            "Repeated merge exceeded the limit");
}

void interrupted_database_writer() {
    using namespace dc24h::installer;
    const TestDirectory directory("dc24h-installer-interruption");
    const auto completion = directory.path / "completed";
    CommandOptions options;
    options.interruptible = false;
    handle_install_signals();
    rejects([&] {
        execute_command({"/bin/sh", "-c", "kill -TERM \"$1\" && /bin/sleep 1 && printf complete > \"$2\"",
                         "database-writer", std::to_string(::getpid()), completion.string()}, options);
    }, "Installation interrupted.");
    process_test::require(process_test::read_file(completion) == "complete",
                          "Installer handled the interruption before the writer finished");
}

int main(int argc, char** argv) {
    return beta_test::test_main([&] {
        require(argc == 3, "Usage: install_dc24h_config_tests SOURCE INSTALLER");
        config_and_summary(argv[1], argv[2]);
        smtp_and_diagnostics();
        resume();
        rendered_config(argv[1]);
        language_catalog_merge(argv[1]);
        interrupted_database_writer();
    });
}
