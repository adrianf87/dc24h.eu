Strings service_command(const char* operation, const Strings& units) {
    Strings args{"systemctl", operation, "--"};
    args.insert(args.end(), units.begin(), units.end());
    return args;
}

void activate(const Strings& units) {
    run(service_command("start", units));
    const auto deadline = std::chrono::steady_clock::now() + 20s;
    while (!webadmin_ready()) {
        check_interrupted();
        require(std::chrono::steady_clock::now() < deadline, "WebAdmin nie zgłosił gotowości na porcie lokalnym");
        std::this_thread::sleep_for(500ms);
    }
    for (const auto& unit : units) {
        run({"systemctl", "is-active", "--quiet", unit});
    }
    run({"a2ensite", apache_site.stem()});
    configure_apache();
    run(service_command("enable", units));
}

void verify_smtp_delivery(const Fields& smtp, const InstallPaths& paths) {
    const auto& sender = smtp.at("SMTP_FROM");
    const auto message = "From: " + sender + "\nTo: " + sender + "\nSubject: dc24h.eu SMTP setup test\n\n"
        "SMTP submission test from the dc24h.eu installer.\n";
    CommandOptions options;
    options.input = message;
    options.quiet = true;
    options.timeout = 15s;
    try {
        run({"runuser", "-u", "dc24h-webadmin", "--", "/usr/bin/msmtp",
             "--file=" + (paths.web_mail / ".msmtprc").string(), "-t"}, options);
    } catch (const upgrade::Error&) {
        check_interrupted();
        throw upgrade::Error("Test SMTP nie powiódł się. Sprawdź login, hasło, TLS i uprawnienia nadawcy SMTP.");
    }
}

class SchemaDatabase {
public:
    SchemaDatabase(const DatabaseSettings& settings, const fs::path& path)
        : parameters_{{"config", path.string()}, {"name", settings.name}, {"socket", settings.socket},
                      {"host", settings.host}, {"port", settings.port}} {
        call("configure", {settings.user, settings.password});
    }

    Json call(std::string_view operation, std::initializer_list<Json> values = {}) const {
        check_interrupted();
        Json input = Json::array({operation, parameters_});
        for (const auto& value : values) {
            input.push_back(value);
        }
        return web_database(input, check_interrupted);
    }

private:
    Json parameters_;
};

InstallSettings browser_settings(const WebSetupSettings& web, const Json& form, const BrowserEndpoints& endpoints) {
    InstallSettings settings;
    settings.node = web.node;
    settings.jobs = web.jobs;
    settings.web = endpoints.web;
    settings.web_scheme = web.scheme;
    settings.hub = endpoints.hub;
    settings.hub_home = optional_string(form.at("hub_home"));
    settings.hub_name = form.at("hub_name").get<std::string>();
    settings.db = form.at("target").get<DatabaseSettings>();
    settings.db_admin = settings.db.user;
    settings.db_admin_password = settings.db.password;
    settings.webadmin_owner = form.at("web_owner").get<std::string>();
    settings.hub_owner = optional_string(form.at("previous_hub_owner")).value_or(settings.webadmin_owner);
    settings.webadmin_password = form.at("owner_password").get<std::string>();
    settings.hub_owner_adc_password = form.at("owner_adc_password").get<std::string>();
    settings.admin_email = form.at("owner_email").get<std::string>();
    settings.smtp = form.at("smtp").get<Fields>();
    settings.smtp_password = form.at("smtp_password").get<std::string>();
    return settings;
}

Json checked_browser_files(const fs::path& source, const fs::path& node, const Json& inventory, const Strings& units) {
    const auto indexed = index_inventory(inventory);
    auto paths = inventory_paths(planned_manifest(source, node));
    paths.insert((systemd_directory / units.front()).string());
    const auto services = installed_unit_paths();
    auto destinations = paths;
    destinations.insert(services.begin(), services.end());
    verify_destinations(destinations, indexed);
    upgrade::validate_npm_tree(inventory, true);
    const auto changes = upgrade::plan_files(inventory, paths, services);
    verify_destinations(changes.at("retire").get<std::set<std::string>>(), indexed);
    return indexed;
}

Json deploy(const fs::path& support, SetupPortal& portal, const WebSetupSettings& web, const Json& form,
            const fs::path& source, const Json& release, const Json& installed, const fs::path& temporary) {
    const auto version = release.at("version").get<std::string>();
    const auto endpoints = browser_endpoints(source, web, form, installed);
    auto settings = browser_settings(web, form, endpoints);
    const InstallPaths paths(settings.hub_home);
    paths.check();
    auto plan = installation_plan(settings);
    plan["hub"]["public_trust"] = endpoints.certificate.public_trust;
    const auto upgrading = form.at("action") == "upgrade";
    const auto mode = form.at("database_mode").get<std::string>();
    const auto keep = preserves_accounts(form);
    const auto old_settings = upgrading ? form.at("source").get<DatabaseSettings>() : DatabaseSettings{};
    check_remote_gateway_stopped();
    if (settings.db.local() || !settings.db.socket.empty() || (upgrading && (old_settings.local() || !old_settings.socket.empty()))) {
        run({"systemctl", "start", "mariadb.service"});
    }
    const SchemaDatabase target(settings.db, temporary / "target.cnf");
    std::unique_ptr<SchemaDatabase> source_db;
    const SchemaDatabase* previous_database = nullptr;
    Json previous_release;
    Json inventory;
    if (upgrading) {
        if (mode != "same") {
            source_db = std::make_unique<SchemaDatabase>(old_settings, temporary / "source.cnf");
        }
        previous_database = source_db ? source_db.get() : &target;
        previous_release = previous_database->call("installed-release", {installed.at("id")});
        require_upgrade_path(release, previous_release);
        inventory = previous_database->call("inventory", {previous_release});
    }
    if (mode != "same") {
        target.call("require-empty");
    }
    const auto build = temporary / "build";
    portal.update("Kompilacja huba " + version);
    build_release(source, build, web.jobs);
    portal.update("Kompilacja WebAdmin " + version);
    prepare_stage4_release(source, build, web.node);
    const auto units = release_services(source).at("units").get<Strings>();
    const auto previous = previous_services();
    auto backup = temporary;
    const bool preserve_backup = upgrading;
    const auto tracked_paths = recovery_paths(settings.hub_home);
    Json sql_backup;
    std::optional<FileSnapshot> files;
    Json indexed;
    auto record = installed;
    bool files_changed = false;
    bool db_changed = false;
    bool services_changed = false;
    bool activation_attempted = false;
    std::string_view apply_phase = "preparing";
    const auto record_phase = [&](std::string_view phase, const Json& fields = Json::object()) {
        check_interrupted();
        if (preserve_backup) {
            upgrade::journal(backup, phase, fields);
            apply_phase = phase;
            check_interrupted();
        }
    };
    try {
        if (previous_database) {
            indexed = checked_browser_files(source, web.node / "bin/node", inventory, units);
            ensure_backup_directory();
            backup = make_private_directory(backup_directory, old_settings.name + "-web-upgrade-");
            sync_directory(backup_directory);
            record_phase("stopping-services", {{"source", previous_release}, {"target", version},
                {"database_mode", mode}, {"source_database", old_settings.name}, {"target_database", settings.db.name},
                {"previous_services", service_observation(previous)}});
            std::cout << "Kopia aktualizacji " << backup.string() << std::endl;
            services_changed = true;
            if (unlink_site()) {
                configure_apache();
            }
            stop_services(previous);
            check_stopped();
            check_bindings(settings.web, settings.hub, settings.web_scheme);
            require(previous_database->call("installed-release", {installed.at("id")}) == previous_release &&
                    previous_database->call("inventory", {previous_release}) == inventory,
                    "Stan starej instalacji zmienił się podczas przygotowania aktualizacji");

            portal.update("Kopia starej bazy i plików instalacji");
            record_phase("backing-up");
            sql_backup = previous_database->call("backup", {backup.string(), migration_directory});
            files = snapshot(backup, tracked_paths);
            record_phase("backed-up", {{"sql_sha256", sql_backup.at(1)}, {"files_sha256", files->hash}});
            if (keep) {
                record["plan"] = plan;
            } else {
                record = new_installation_record(plan);
            }
            record_phase("retiring-files");
            files_changed = true;
            remove_installed_units(indexed, units);
            if (exists_entry(apache_site)) {
                fs::remove(upgrade::verify_managed_file(indexed.at(apache_site.string())));
            }
            run({"systemctl", "daemon-reload"});
            publish_installation_record(record, true);
            if (mode == "copy") {
                target.call("require-empty");
                record_phase("copying-database");
                db_changed = true;
                target.call("restore", {sql_backup.at(0), sql_backup.at(1)});
                require(target.call("installed-release", {installed.at("id")}) == previous_release,
                        "Kopia bazy ma inny stan instalacji");
            }
        } else {
            check_bindings(settings.web, settings.hub, settings.web_scheme);
            record = prepare_installation_record(plan, false, false);
            files = snapshot(backup, tracked_paths, false);
            files_changed = true;
            ensure_directory(config_directory, 0700);
            publish_installation_record(record, installed.is_object());
        }

        portal.update("Instalowanie huba i WebAdmin");
        record_phase("publishing-files");
        create_hub_user(paths);
        prepare_hub_state(record, settings.db.password, true);
        if (endpoints.generate_hub_certificate) {
            generate_certificate(endpoints.certificate, paths, settings.hub.domain);
        }
        Fields requested;
        for (const auto& [target_name, field] : {std::pair{"hub", "hub"}, {"webadmin", "web"}}) {
            const auto prefix = std::string(field);
            const auto kind = form.at(prefix + "_certificate_mode").get<std::string>();
            if (kind != "auto" || form.at(prefix + "_certificate_directory") != "") {
                requested[target_name] = kind == "auto" ? "" : kind;
            }
        }
        configure_certificates(source, settings, paths, requested);
        auto manifest = publish_release(support, source, build, settings, true);
        if (previous_database) {
            auto new_paths = inventory_paths(manifest);
            new_paths.insert((systemd_directory / units.front()).string());
            remove_retired_files(upgrade::plan_files(inventory, new_paths, installed_unit_paths()), indexed);
        }
        if (endpoints.certificate.chain == paths.hub / "tls/fullchain.pem") {
            manifest.push_back({{"component", "config"}, {"installed_path", endpoints.certificate.chain.string()},
                {"source_path", "generated:adcs-cert"}, {"is_secret", false}});
            manifest.push_back({{"component", "config"}, {"installed_path", endpoints.certificate.key.string()},
                {"source_path", "generated:adcs-key"}, {"is_secret", true}});
        }

        portal.update("Migracje MariaDB i przygotowanie kont");
        if (!db_changed && mode != "same") {
            target.call("require-empty");
        }
        record_phase("migrating-database");
        db_changed = true;
        BootstrapOptions options;
        options.existing_database_account = true;
        options.keep_owners = keep;
        bootstrap(source, record, settings, options);
        if (!settings.smtp.empty()) {
            portal.update("Test wysyłania SMTP");
            verify_smtp_delivery(settings.smtp, paths);
        }
        install_hub(source, settings, paths, endpoints.certificate.public_trust, true);
        record_inventory(source, record, settings, std::move(manifest));
        portal.update("Uruchamianie usług");
        record_phase("starting-services");
        services_changed = true;
        activation_attempted = true;
        activate(units);
        auto result = browser_result(settings, endpoints.certificate.public_trust);
        record_phase("installed", {{"version", version}});
        return result;
    } catch (...) {
        recover_from_interrupt();
        const bool has_journal = preserve_backup && backup != temporary;
        if (has_journal) {
            recovery_journal(backup, "rollback-required", {{"apply_phase", apply_phase}});
        }

        Strings failures;
        const auto recover_step = [&](std::string_view step, const auto& recover) {
            try {
                recover();
                return true;
            } catch (const std::exception& error) {
                failures.emplace_back(step);
                std::cerr << "Błąd wycofywania w etapie " << step << ": " << error.what() << '\n';
                return false;
            }
        };
        bool reload_site = false;
        bool services_restarted = false;
        if (services_changed && (files_changed || db_changed)) {
            recover_step("stop-services", [&] {
                reload_site = unlink_site();
                if (activation_attempted) {
                    quiesce_activation(units, capture);
                }
                check_stopped();
                for (const auto& [unit, properties] : previous.units) {
                    if (!properties.enabled && fs::is_regular_file(systemd_directory / unit)) {
                        run({"systemctl", "disable", unit});
                    }
                }
            });
        }
        if (failures.empty()) {
            bool database_restored = true;
            if (db_changed) {
                database_restored = recover_step("database", [&] {
                    if (mode == "same") {
                        target.call("remove-new-objects", {sql_backup.at(2), sql_backup.at(3)});
                        target.call("restore", {sql_backup.at(0), sql_backup.at(1)});
                    } else {
                        target.call("remove-new-objects", {Json::array(), Json::array()});
                        target.call("require-empty");
                    }
                });
            }
            bool files_restored = true;
            if (files_changed) {
                files_restored = recover_step("files", [&] {
                    require(files.has_value(), "Brak kopii plików potrzebnej do wycofania");
                    upgrade::restore_files(backup, files->archive, files->hash, tracked_paths);
                    run({"systemctl", "daemon-reload"});
                    reload_msmtp_profile();
                });
            }
            bool previous_database_ready = database_restored;
            if (services_changed && files_restored && previous_database && (mode != "same" || database_restored)) {
                previous_database_ready = recover_step("verify-previous-database", [&] {
                    require(previous_database->call("installed-release", {installed.at("id")}) == previous_release &&
                            previous_database->call("inventory", {previous_release}) == inventory,
                        "Odtworzona baza ma inny stan poprzedniej instalacji");
                });
            }
            if (services_changed && files_restored && previous_database_ready) {
                services_restarted = recover_step("start-services", [&] { restart_services(previous, reload_site); });
            }
        }
        if (has_journal) {
            recovery_journal(backup, failures.empty() ? "rolled-back" : "rollback-failed",
                {{"failures", failures}, {"previous_services_restored", services_restarted}});
            if (!failures.empty()) {
                std::cerr << "Użyj zapisanej kopii aktualizacji do odtworzenia instalacji.\n";
            }
        }
        throw;
    }
}
