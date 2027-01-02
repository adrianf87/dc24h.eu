void certificates(const BrowserFixture& fixture) {
    using namespace dc24h::installer;
    const TestDirectory directory("dc24h-web-certs");
    const auto chain = directory.path / "cert.pem";
    const auto key = directory.path / "privkey.pem";
    fixture.certificate(chain, key, panel_domain);
    const auto certificate = certificate_from(directory.path, panel_domain, "custom");
    process_test::require(!certificate.public_trust && certificate.chain == chain);
    rejects([&] { (void)certificate_from(directory.path, "wrong.example.test", "custom"); }, "DNS SAN");
    const WebSetupSettings https{"https", panel_domain, "443", "127.0.0.1", "custom", certificate, "/usr", "1"};
    const auto vhost = setup_apache_config(https, "/run/setup.sock", "17178");
    process_test::require(vhost.find("Listen 127.0.0.1:17178 https") != vhost.npos &&
        vhost.find("SSLCertificateFile \"" + chain.string() + '"') != vhost.npos &&
        vhost.find("!^panel\\.example\\.test:17178$") != vhost.npos &&
        vhost.find("SSLProtocol -all +TLSv1.2 +TLSv1.3") != vhost.npos);
    auto invalid_setup = https;
    invalid_setup.scheme = "http";
    rejects([&] { (void)setup_apache_config(invalid_setup, "/run/setup.sock", "17178"); }, "HTTPS");
    invalid_setup.scheme = "https";
    invalid_setup.certificate.reset();
    rejects([&] { (void)setup_apache_config(invalid_setup, "/run/setup.sock", "17178"); }, "HTTPS");
    const WebSetupSettings http{"http", panel_domain, "80", "127.0.0.1", "", std::nullopt, "/usr", "1"};
    const auto http_vhost = setup_apache_config(http, "/run/setup.sock", "17178");
    process_test::require(http_vhost.find("Listen 127.0.0.1:17178 http\n") != http_vhost.npos &&
        http_vhost.find("SSLEngine") == http_vhost.npos && http_vhost.find("SSLCertificate") == http_vhost.npos);
    rejects([&] { (void)reserve_setup_port(https, "443"); }, "Port kreatora");
    const auto wildcard = directory.path / "wildcard.pem";
    const auto wildcard_key = directory.path / "wildcard.key";
    fixture.certificate(wildcard, wildcard_key, "*.example.test");
    verify_certificate({wildcard, wildcard_key, false}, panel_domain, false);
    rejects([&] { verify_certificate({wildcard, wildcard_key, false}, panel_domain, true); }, "validation");
    const auto ca = directory.path / "ca.pem";
    const auto ca_key = directory.path / "ca.key";
    const auto request_config = directory.path / "request.cnf";
    write_private_file(request_config, "[req]\ndistinguished_name = subject\n[subject]\n");
    process_test::run_command({fixture.openssl, "req", "-config", request_config, "-x509", "-newkey", "rsa:2048",
        "-nodes", "-days", "1",
        "-subj", "/CN=" + std::string(panel_domain), "-addext", "subjectAltName=DNS:" + std::string(panel_domain),
        "-addext", "basicConstraints=critical,CA:TRUE", "-out", ca.string(), "-keyout", ca_key.string()},
        directory.path / "ca.log", "Generate an installer certificate fixture");
    fs::permissions(ca, fs::perms::group_write | fs::perms::others_write, fs::perm_options::remove);
    rejects([&] { verify_certificate({ca, ca_key, false}, panel_domain, false); }, "server leaf");

    const auto uid = ::geteuid();
    const auto live = directory.path / "letsencrypt/live";
    const auto archive = directory.path / "letsencrypt/archive";
    const auto panel_input = directory.path / "webadmin/fullchain.pem";
    const CertificateStore store(directory.path / "ssl", uid, live, archive, panel_input);
    const Json domains{{"hub", hub_domain}, {"webadmin", panel_domain}};
    for (const auto& [target, domain] : {std::pair{"hub", hub_domain}, {"webadmin", panel_domain}}) {
        const auto path = directory.path / target;
        fs::create_directory(path);
        fs::permissions(path, fs::perms::owner_all);
        const auto fullchain = path / "fullchain.pem";
        const auto private_key = path / "privkey.pem";
        fixture.certificate(fullchain, private_key, domain);
        store.import_files(target, domain, fullchain, private_key, "custom");
    }
    store.save_domains(domains);
    const auto status = store.status();
    process_test::require(status.at("hub").at("domain") == hub_domain && status.at("webadmin").at("domain") == panel_domain);
    process_test::require(status.at("hub").at("mode") == "custom");
    rejects([&] { (void)CertificateStore(directory.path / "ssl", uid + 1).status(); }, "Unsafe certificate directory");
    const fs::path hub_current = status.at("hub").at("directory").get<std::string>();
    const fs::path panel_current = status.at("webadmin").at("directory").get<std::string>();
    process_test::require(process_test::read_file(hub_current / "fullchain.pem") == process_test::read_file(directory.path / "hub/fullchain.pem"));
    process_test::require(fs::status(hub_current / "privkey.pem").permissions() == (fs::perms::owner_read | fs::perms::owner_write));
    const auto previous = fs::read_symlink(hub_current);
    rejects([&] { store.select("hub", "wrong.example.test", "custom"); }, "validation");
    const fs::path staged = status.at("hub").at("staged_directory").get<std::string>();
    write_private_file(staged / "privkey.pem", process_test::read_file(directory.path / "webadmin/privkey.pem"));
    rejects([&] { store.select("hub", hub_domain, "custom"); }, "matching key");
    process_test::require(fs::read_symlink(hub_current) == previous);

    const auto lineage = live / "panel.example.test-0001";
    const auto archived = archive / lineage.filename();
    fs::create_directories(lineage);
    fs::create_directories(archived);
    for (const auto& path : {live.parent_path(), live, archive, lineage, archived}) {
        fs::permissions(path, fs::perms::owner_all);
    }
    for (const auto& [name, version] : {std::pair{"fullchain.pem", "fullchain1.pem"}, {"privkey.pem", "privkey1.pem"}}) {
        fs::copy_file(directory.path / "webadmin" / name, archived / version);
        fs::create_symlink(fs::path("../../archive") / lineage.filename() / version, lineage / name);
    }
    store.select("webadmin", panel_domain, "letsencrypt", lineage.string());
    process_test::require(store.status().at("webadmin").at("directory") == lineage.string());
    process_test::require(process_test::read_file(panel_current / "fullchain.pem") == process_test::read_file(panel_input));
    rejects([&] { store.select("webadmin", panel_domain, "letsencrypt", (live / "../archive").string()); });
    fs::rename(archived / "privkey1.pem", archived / "privkey2.pem");
    fs::remove(lineage / "privkey.pem");
    fs::create_symlink(fs::path("../../archive") / lineage.filename() / "privkey2.pem", lineage / "privkey.pem");
    rejects([&] { store.select("webadmin", panel_domain, "letsencrypt", lineage.string()); }, "versions differ");
    process_test::require(default_hub_home("Łódź ＤＣ") == "/var/lib/dc24h.eu/lodz-dc");
    process_test::require(default_hub_home("東京") == "/var/lib/dc24h.eu/hub-130016b2599b");

    if (has_tool("ip")) {
        auto split = fixture.values;
        split.update({{"domain_mode", "split"}, {"web_domain", panel_domain}, {"hub_domain", hub_domain},
                      {"hub_cert_mode", "custom"}, {"hub_cert_dir", (directory.path / "hub").string()}});
        const auto endpoints = browser_endpoints(fixture.root, https, fixture.form(split), nullptr);
        process_test::require(!endpoints.generate_hub_certificate && !endpoints.certificate.public_trust &&
            endpoints.web.fullchain == chain && endpoints.hub.fullchain == directory.path / "hub/fullchain.pem");
        InstallSettings settings;
        settings.web = endpoints.web;
        settings.hub = endpoints.hub;
        const auto result = browser_result(settings, false);
        const auto url = result.at("adcs").get<std::string>();
        process_test::require(url.starts_with("adcs://hub.example.test:1512/?kp=SHA256/") &&
            std::regex_match(url.substr(url.rfind('/') + 1), std::regex("[A-Z2-7]{52}")));
        const auto plain = browser_endpoints(fixture.root, http, fixture.form(split), nullptr);
        process_test::require(plain.web.fullchain.empty() && plain.web.private_key.empty() &&
            plain.hub.fullchain == endpoints.hub.fullchain && plain.hub.adc_port == "1511");
        settings.web = plain.web;
        settings.web_scheme = http.scheme;
        settings.hub = plain.hub;
        const auto plain_result = browser_result(settings, false);
        process_test::require(plain_result.at("webadmin") == "http://panel.example.test" &&
            plain_result.at("adc") == "adc://hub.example.test:1511" && plain_result.at("adcs") == url);
    }
}

void form_and_bootstrap(const BrowserFixture& fixture) {
    const auto fresh = fixture.form(fixture.values);
    require(fresh.at("web_owner") == "PanelOwner" && fresh.at("owner_password") == panel_password &&
        fresh.at("owner_adc_password") == adc_password && fresh.at("previous_hub_owner").is_null());
    auto identical = fixture.values;
    identical["owner_adc_password"] = panel_password;
    rejects([&] { (void)fixture.form(identical); }, "osobnego hasła");
    require(fresh.at("hub_domain") == panel_domain && fresh.at("hub_home") == "/var/lib/dc24h.eu/panel.example.test");
    require(fresh.at("smtp").at("SMTP_FROM") == mail_user && fresh.at("smtp").at("SMTP_FROM") != fresh.at("owner_email"));
    auto split = fixture.values;
    split.update({{"domain_mode", "split"}, {"web_domain", "new-panel.example.test"}, {"hub_domain", hub_domain},
                  {"hub_name", "Europe"}, {"hub_home", "/srv/dc24h/hub-one"}});
    const auto separated = fixture.form(split);
    require(separated.at("web_domain") == "new-panel.example.test" && separated.at("hub_domain") == hub_domain &&
            separated.at("hub_home") == "/srv/dc24h/hub-one");
    for (const auto* invalid : {"relative/hub", "/srv/../etc/hub", "/var/lib/dc24h-stage3/other", "/srv/hub%d"}) {
        split["hub_home"] = invalid;
        rejects([&] { (void)fixture.form(split); }, "katalogu domowego");
    }
    split["hub_home"] = "";
    split["hub_name"] = "Polska\nEurope";
    rejects([&] { (void)fixture.form(split); }, "nazwę huba");
    for (const auto* field : {"shared_owner", "hub_owner", "hub_password", "owner_cid"}) {
        auto invalid = fixture.values;
        invalid[field] = "fixture";
        rejects([&] { (void)fixture.form(invalid); }, "jednym kontem");
    }
    for (const auto* field : {"db_password", "smtp_password"}) {
        auto invalid = fixture.values;
        invalid[field] = panel_password;
        rejects([&] { (void)fixture.form(invalid); }, "różnych haseł");
    }
    auto smtp = fixture.values;
    smtp["smtp_user"] = "login";
    rejects([&] { (void)fixture.form(smtp); }, "adres nadawcy");
    smtp["smtp_from"] = "authorized@example.test";
    require(fixture.form(smtp).at("smtp").at("SMTP_FROM") == "authorized@example.test");

    const Json old{{"plan", {{"database", "previous_hub"}, {"hub", {{"domain", "old-hub.example.test"}}},
             {"webadmin", {{"domain", "old-panel.example.test"}}}, {"webadmin_owner", "PreviousPanel"},
             {"hub_owner", "PreviousOwner"}, {"hub_home", "/srv/dc24h/recorded"}}}};
    auto upgrade = fixture.values;
    upgrade.update({{"action", "upgrade"}, {"release", fixture.version}, {"database_mode", "same"},
                    {"db_name", "previous_hub"}});
    const auto same = fixture.form(upgrade, old);
    require(same.at("source") == same.at("target") && same.at("web_owner") == "PreviousPanel" &&
            same.at("previous_hub_owner") == "PreviousOwner" && same.at("owner_password") == "" && same.at("smtp").empty());
    require(same.at("web_domain") == "old-panel.example.test" && same.at("hub_home") == "/srv/dc24h/recorded");
    upgrade["hub_home"] = "/srv/dc24h/other";
    rejects([&] { (void)fixture.form(upgrade, old); }, "katalogu zapisanego");
    upgrade.erase("hub_home");
    upgrade["smtp_mode"] = "replace";
    const auto replaced = fixture.form(upgrade, old);
    require(replaced.at("smtp").at("SMTP_FROM") == mail_user);
    upgrade.update({{"old_db_name", "previous_hub"}, {"old_db_host", "old-db.example.test"}, {"old_db_port", "4406"},
        {"old_db_user", "old_hub"}, {"old_db_password", "Fixture.OldDbPassword42"},
        {"db_name", "new_hub"}, {"database_mode", "copy"}});
    const auto copied = fixture.form(upgrade, old);
    require(copied.at("previous_hub_owner") == "PreviousOwner" && copied.at("source").at("name") == "previous_hub" &&
            copied.at("target").at("name") == "new_hub");
    upgrade["database_mode"] = "fresh";
    const auto replaced_db = fixture.form(upgrade, old);
    require(replaced_db.at("previous_hub_owner").is_null() && replaced_db.at("owner_password") == panel_password);
    upgrade["release"] = "/etc";
    rejects([&] { (void)fixture.form(upgrade, old); }, "release");

    const auto record = dc24h::installer::new_installation_record(Json::object());
    for (const auto* form : {&fresh, &replaced}) {
        InstallSettings settings;
        settings.web = {panel_domain, "127.0.0.1", "127.0.0.1", "443", "", ""};
        settings.db = form->at("target").get<dc24h::installer::DatabaseSettings>();
        settings.webadmin_owner = form->at("web_owner").get<std::string>();
        settings.hub_owner = dc24h::installer::optional_string(form->at("previous_hub_owner")).value_or(settings.webadmin_owner);
        settings.webadmin_password = form->at("owner_password").get<std::string>();
        settings.hub_owner_adc_password = form->at("owner_adc_password").get<std::string>();
        settings.admin_email = form->at("owner_email").get<std::string>();
        settings.smtp = form->at("smtp").get<dc24h::installer::Fields>();
        settings.smtp_password = form->at("smtp_password").get<std::string>();
        settings.hub_home = dc24h::installer::optional_string(form->at("hub_home"));
        const bool keep = form == &replaced;
        const auto body = dc24h::installer::bootstrap_configuration(fixture.root, record, settings,
            {.existing_database_account = true, .keep_owners = keep});
        require(body.find("SMTP_FROM=mail@example.test\n") != body.npos && body.find("WEBADMIN_HTTPS=true\n") != body.npos);
        settings.web_scheme = "http";
        const auto http = dc24h::installer::bootstrap_configuration(fixture.root, record, settings,
            {.existing_database_account = true, .keep_owners = keep});
        require(http.find("WEBADMIN_HTTPS=false\n") != http.npos);
        require(body.find("HUB_HOME=" + *settings.hub_home + '\n') != body.npos);
        if (keep) {
            require(body.find("KEEP_OWNERS=true\n") != body.npos && body.find("SMTP_REPLACE=true\n") != body.npos);
            require(body.find("HUB_OWNER_USERNAME=PreviousOwner\n") != body.npos);
            require(body.find("HUB_OWNER_ADC_PASSWORD=\n") != body.npos);
        } else {
            require(body.find("KEEP_OWNERS=false\n") != body.npos && body.find("HUB_OWNER_SHARED=true\n") != body.npos);
            require(body.find("HUB_OWNER_PASSWORD=" + std::string(panel_password) + '\n') != body.npos);
            require(body.find("HUB_OWNER_ADC_PASSWORD=" + std::string(adc_password) + '\n') != body.npos);
        }
    }
}

void manifests(const BrowserFixture& fixture) {
    const auto metadata = dc24h::installer::release_metadata(fixture.root);
    const auto manifest = dc24h::installer::planned_manifest(fixture.root, "/opt/node24/bin/node");
    const auto files = dc24h::installer::inventory_paths(manifest);
    require(files.contains("/opt/dc24h/bin/dc24h-install"));
    require(files.contains("/opt/dc24h/bin/dc24h-install-support") && !files.contains("/opt/dc24h/scripts/dc24h_certificates.py"));
    for (const auto* name : {"apache2-webadmin.conf.example", "apache2-webadmin-https.conf.example",
                             "apache2-webadmin-https-proxy.conf.example"}) {
        const auto example = std::string("config/") + name;
        require(std::ranges::any_of(manifest, [&](const auto& file) {
            return file.at("installed_path") == "/opt/dc24h/" + example &&
                   file.at("source_path") == example && file.at("component") == "config";
        }), "Apache example missing from the upgrade inventory");
    }
    for (const auto* binary : {"dc24h", "dc24h-owner", "dc24h-service-controller", "dc24h-stage4-webadmin-bridge", "dc24h-stage4-vps-preflight",
                               "dc24h-tls-renewal", "dc24h-tls-certbot-deploy-hook"}) {
        require(std::ranges::any_of(manifest, [binary](const auto& file) {
            return file.at("installed_path") == std::string("/opt/dc24h/bin/") + binary &&
                   file.at("source_path") == std::string("build/") + binary;
        }), "Native Stage IV executable missing from the upgrade inventory");
    }
    for (const auto* file : {"dc24h-control.service.example", "dc24h-control.sysusers.example",
                             "49-dc24h-control.rules.example"}) {
        const auto source = std::string("config/") + file;
        require(std::ranges::any_of(manifest, [&](const auto& entry) {
            return entry.at("installed_path") == "/opt/dc24h/" + source &&
                   entry.at("source_path") == source && entry.at("component") == "config";
        }), "Service controller example missing from the upgrade inventory");
    }
    require(std::ranges::any_of(manifest, [](const auto& file) {
        return file.at("installed_path") == "/usr/local/sbin/dc24h-stage4-init" && file.at("source_path") == "build/dc24h-stage4-init";
    }));
    require(std::ranges::any_of(manifest, [](const auto& file) {
        return file.at("installed_path") == "/usr/local/share/dc24h/stage4/panel-react.js" &&
               file.at("source_path") == "webadmin/public-stage4/panel-react.js";
    }), "Built WebAdmin panel missing from the upgrade inventory");
    for (const std::string_view asset : {"index.html", "zasady.html", "panel.js"}) {
        require(std::ranges::any_of(manifest, [asset](const auto& file) {
            return file.at("installed_path") == "/usr/local/share/dc24h/stage4/" + std::string(asset) &&
                   file.at("source_path") == "webadmin/public-stage4/" + std::string(asset);
        }), "Public WebAdmin asset missing from the upgrade inventory");
    }
    for (const std::string_view name : {"public-main.mjs", "stage4-init.mjs", "remote-main.mjs",
                                       "remote-private-init.mjs", "remote-mfa-tool.mjs", "remote-passkey-recovery.mjs"}) {
        require(std::ranges::any_of(manifest, [name](const auto& file) {
            return file.at("installed_path") == "/opt/dc24h/webadmin/dist/" + std::string(name) &&
                   file.at("source_path") == "webadmin/dist-server/" + std::string(name);
        }), "Built WebAdmin bundle missing from the upgrade inventory");
    }
    const TestDirectory older("stage4-bundle-path");
    fs::create_directory(older.path / "webadmin");
    write_private_file(older.path / "webadmin/package.json", R"({"scripts":{"build:remote:ci":"esbuild"}})");
    require(dc24h::installer::stage4_webadmin_bundle_directory(older.path) == "webadmin/dist",
            "Older checkouts still build into the original bundle directory");
    fs::create_directories(older.path / "database/stage4");
    write_private_file(older.path / "database/stage4/0001_schema.sql", "fixture");
    const auto older_files = dc24h::installer::inventory_paths(
        dc24h::installer::planned_manifest(older.path, "/opt/node24/bin/node"));
    for (const auto* name : {"apache2-webadmin-remote.conf.example", "dc24h-remote-gateway.service.example"}) {
        const auto example = std::string("config/") + name;
        require(std::ranges::any_of(manifest, [&example](const auto& file) {
            return file.at("installed_path") == "/opt/dc24h/" + example &&
                   file.at("source_path") == example && file.at("component") == "config";
        }), "Remote WebAdmin example missing from the upgrade inventory");
        require(older_files.contains("/opt/dc24h/" + example), "Missing source example must fail release preflight");
    }
    const auto retired = {"/opt/dc24h/scripts/dc24h_certificates.py", "/opt/dc24h/scripts/stage4_maxminddb.py",
                          "/opt/dc24h/scripts/stage4_webadmin_bridge.py"};
    Json old = Json::array({
        {{"installed_path", "/usr/local/sbin/dc24h-stage4-init"}, {"component", "script"}, {"is_secret", false}},
        {{"installed_path", "/opt/dc24h/bin/dc24h"}, {"component", "hub"}, {"is_secret", false}}
    });
    for (const auto* path : retired) {
        old.push_back({{"installed_path", path}, {"component", "script"}, {"is_secret", false}});
    }
    const auto changes = dc24h::upgrade::plan_files(old, files, {});
    require(changes.at("retire") == Json(retired));
    require(changes.at("existing") == Json::array({"/opt/dc24h/bin/dc24h", "/usr/local/sbin/dc24h-stage4-init"}));
    require(metadata.at("hub_version") == fixture.version && metadata.at("webadmin_version") == fixture.version);
    require(metadata.at("release_name") == metadata.at("db_schema_version"));
    require(fixture.release.at("hub_migration") == 15 && fixture.release.at("webadmin_migration") == 11);
    require(dc24h::installer::stage4_webadmin_build_scripts(fixture.root) ==
            std::vector<std::string>{"typecheck", "build:public:ci", "build:stage4-init", "build:remote:ci", "build:remote:tools"},
            "The upgrade must rehearse every published Stage IV bundle");
    const std::string rc1 = "0.9.20-rc.1+build.";
    const std::string rc2 = "0.9.20-rc.2+build.";
    const auto number = std::stoi(fixture.version.substr(rc2.size()));
    const auto prior = [](const std::string& version, int native, int web) {
        return Json{{"version", version}, {"native", native}, {"webadmin", web}};
    };
    require(fixture.release.at("from").size() == static_cast<std::size_t>(number - 19));
    for (int build = 20; build <= number; ++build) {
        const auto version = (build <= 41 ? rc1 : rc2) + std::to_string(build);
        dc24h::installer::require_upgrade_path(fixture.release, prior(version, build >= 53 ? 13 : 12, build >= 53 ? 11 : 7));
    }
    dc24h::installer::require_upgrade_path(fixture.release, prior(rc2 + "86", 14, 11));
    const auto native_level = fixture.release.at("hub_migration").get<int>();
    const auto web_level = fixture.release.at("webadmin_migration").get<int>();
    dc24h::installer::require_upgrade_path(fixture.release, prior(rc2 + std::to_string(number - 1), native_level, web_level));
    dc24h::installer::require_upgrade_path(fixture.release, prior(fixture.version, native_level, web_level));
    for (const auto& invalid : {prior(rc2 + std::to_string(number + 1), 13, 11),
                               prior("0.1.0", 1, 1), prior(fixture.version, native_level + 1, web_level),
                               prior(fixture.version, native_level, web_level + 1)}) {
        rejects([&] { dc24h::installer::require_upgrade_path(fixture.release, invalid); }, "no upgrade path");
    }

    const auto directory = fixture.root / "database/stage4";
    const auto sql = dc24h::installer::stage4_migrations(fixture.root);
    Json checksums = Json::array();
    for (std::size_t index = 0; index < sql.size(); ++index) {
        checksums.push_back(Json::array({std::to_string(index + 1), file_sha256(sql[index])}));
    }
    const auto procedures = dc24h::installer::shipped_procedures(directory, checksums);
    require(procedures.find("DELIMITER //") != procedures.npos &&
            procedures.find("WHERE a.id=aid AND a.role='owner' AND a.revision=expected") != procedures.npos &&
            procedures.find("CREATE OR REPLACE PROCEDURE stage4_confirm_registration") != procedures.npos);
    checksums.back()[1] = std::string(64, 'x');
    rejects([&] { (void)dc24h::installer::shipped_procedures(directory, checksums); }, "ledger");
}
