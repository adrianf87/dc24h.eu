#include "web_install.hpp"

#include "dc24h/text/public_text.hpp"
#include "install_upgrade.hpp"
#include "recovery.hpp"
#include "release.hpp"
#include "stage4.hpp"
#include "support.hpp"
#include "web_database.hpp"

#include <chrono>
#include <grp.h>
#include <iostream>
#include <map>
#include <memory>
#include <thread>

namespace dc24h::installer {
namespace {
using namespace std::chrono_literals;

constexpr auto migration_directory = "/opt/dc24h/database/stage4";

bool preserves_accounts(const Json& form) {
    return form.at("action") == "upgrade" && form.at("database_mode") != "fresh";
}

std::optional<EndpointCertificate> requested_certificate(const Json& form, const std::string& target, const std::string& domain) {
    const auto directory = form.at(target + "_certificate_directory").get<std::string>();
    const auto mode = form.at(target + "_certificate_mode").get<std::string>();
    if (mode == "letsencrypt") {
        return certificate_from(directory.empty() ? fs::path(certbot_live) / domain : fs::path(directory), domain, mode);
    }
    if (mode == "custom") {
        require(!directory.empty(), "Podaj katalog własnego certyfikatu i klucza TLS");
        return certificate_from(directory, domain, mode);
    }
    if (!directory.empty()) {
        return certificate_from(directory, domain, fs::path(directory).parent_path() == certbot_live ? "letsencrypt" : "custom");
    }
    return std::nullopt;
}

void generate_certificate(const EndpointCertificate& certificate, const InstallPaths& paths, const std::string& domain) {
    if (!paths.ssl.empty() && certificate.chain.lexically_relative(paths.ssl / "hub/staged") == "fullchain.pem") {
        ensure_directory(paths.ssl, 0700);
        ensure_directory(paths.ssl / "hub", 0700);
    }
    ensure_directory(certificate.chain.parent_path(), 0700);
    const WorkDirectory temporary("/var/tmp", "dc24h-adcs-tls-");
    const auto chain = temporary.path / "fullchain.pem";
    const auto key = temporary.path / "privkey.pem";
    const auto request_config = temporary.path / "request.cnf";
    // OpenSSL 1.1 appends -addext to the distribution's v3_ca defaults.
    publish(request_config, "[req]\ndistinguished_name = subject\n[subject]\n");
    CommandOptions options;
    options.quiet = true;
    run({"openssl", "req", "-config", request_config, "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "365",
        "-subj", "/CN=" + domain,
        "-addext", "subjectAltName=DNS:" + domain, "-addext", "basicConstraints=critical,CA:FALSE",
        "-addext", "extendedKeyUsage=serverAuth", "-out", chain, "-keyout", key}, options);
    check_web_certificate({chain, key, false}, domain);
    publish(certificate.chain, read_file(chain), 0644, 0, 0, true);
    publish(certificate.key, read_file(key), 0600, 0, 0, true);
}

struct UnitState {
    bool active;
    bool enabled;
};

struct ServiceState {
    bool apache;
    std::map<std::string, UnitState> units;
};

ServiceState previous_services() {
    ServiceState result{exists_entry(apache_enabled), {}};
    for (const auto& unit : managed_units()) {
        const auto state = '\n' + capture({"systemctl", "show", "--property=ActiveState,UnitFileState", unit});
        result.units.emplace(unit, UnitState{state.find("\nActiveState=active\n") != state.npos,
            state.find("\nUnitFileState=enabled\n") != state.npos});
    }
    return result;
}

Json service_observation(const ServiceState& state) {
    Json units = Json::object();
    for (const auto& [unit, properties] : state.units) {
        units[unit] = {{"active", properties.active}, {"enabled", properties.enabled}};
    }
    return {{"apache_site_enabled", state.apache}, {"units", std::move(units)}};
}

bool unlink_site() {
    if (!exists_entry(apache_enabled)) {
        return false;
    }
    run({"a2dissite", apache_site.stem()});
    return true;
}

void stop_services(const ServiceState& state) {
    Strings args{"systemctl", "stop"};
    for (const auto& [unit, properties] : state.units) {
        if (properties.active) {
            args.push_back(unit);
        }
    }
    if (args.size() > 2) {
        run(std::move(args));
    }
}

void restart_services(const ServiceState& state, bool reload_site) {
    if (state.apache) {
        run({"a2ensite", apache_site.stem()});
    }
    if (state.apache || reload_site) {
        configure_apache();
    }
    Strings active{"systemctl", "start"};
    Strings enabled{"systemctl", "enable"};
    for (const auto& [unit, properties] : state.units) {
        if (properties.active) {
            active.push_back(unit);
        }
        if (properties.enabled) {
            enabled.push_back(unit);
        }
    }
    if (active.size() > 2) {
        run(std::move(active));
    }
    if (enabled.size() > 2) {
        run(std::move(enabled));
    }
}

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

} // namespace

void quiesce_activation(const Strings& units, const std::function<std::string(Strings)>& invoke) {
    // A failed start can leave queued jobs even if the command was interrupted.
    invoke(service_command("stop", units));
    for (const auto& unit : units) {
        const auto state = invoke({"systemctl", "show", "--property=ActiveState", "--value", "--", unit});
        if (trim(state) == "failed") {
            // Stopping a failed systemd unit does not clear its failed state.
            invoke({"systemctl", "reset-failed", "--", unit});
        }
    }
}

BrowserEndpoints browser_endpoints(const fs::path& source, const WebSetupSettings& web, const Json& form,
                                   const Json& installed) {
    const auto old = form.at("action") == "upgrade" ? installed.at("plan") : Json::object();
    const auto old_web = old.value("webadmin", Json::object());
    const auto old_hub = old.value("hub", Json::object());
    const auto web_domain = form.at("web_domain").get<std::string>();
    const auto hub_domain = form.at("hub_domain").get<std::string>();
    const InstallPaths paths(optional_string(form.at("hub_home")));
    const auto current = [&](const char* target, const std::string& domain) -> std::optional<EndpointCertificate> {
        if (!old.empty()) {
            if (const auto certificate = current_certificate(source, paths, target, domain)) {
                return check_web_certificate(*certificate, domain);
            }
        }
        return std::nullopt;
    };
    std::optional<EndpointCertificate> web_certificate;
    if (web.scheme == "https") {
        web_certificate = requested_certificate(form, "web", web_domain);
        if (!web_certificate) {
            web_certificate = current("webadmin", web_domain);
        }
        if (!web_certificate) {
            require(web.certificate.has_value(), "HTTPS wymaga certyfikatu");
            if (web_domain == web.domain) {
                web_certificate = web.certificate;
            } else if (old_web.value("domain", "") == web_domain && !old_web.value("fullchain", "").empty() &&
                       !old_web.value("private_key", "").empty()) {
                const fs::path chain(old_web.at("fullchain").get<std::string>());
                web_certificate = check_web_certificate({chain, old_web.at("private_key").get<std::string>(),
                    chain.parent_path().parent_path() == certbot_live}, web_domain);
            } else if (web.certificate_mode == "letsencrypt") {
                web_certificate = certificate_from(fs::path(certbot_live) / web_domain, web_domain, "letsencrypt");
            } else {
                web_certificate = check_web_certificate(*web.certificate, web_domain);
            }
        }
    }
    Endpoint web_endpoint{web_domain, web.bind, web.bind, web.port, web_certificate ? web_certificate->chain.string() : "",
                          web_certificate ? web_certificate->key.string() : ""};
    auto certificate = requested_certificate(form, "hub", hub_domain);
    if (!certificate) {
        certificate = current("hub", hub_domain);
    }
    if (!certificate) {
        if (hub_domain == web_domain && web_certificate) {
            certificate = web_certificate;
        } else if (old_hub.value("domain", "") == hub_domain) {
            certificate = check_web_certificate({old_hub.at("fullchain").get<std::string>(),
                old_hub.at("private_key").get<std::string>(), old_hub.value("public_trust", true)}, hub_domain);
        } else if (fs::is_regular_file(fs::path(certbot_live) / hub_domain / "fullchain.pem")) {
            certificate = certificate_from(fs::path(certbot_live) / hub_domain, hub_domain, "letsencrypt");
        }
    }
    const bool generate = !certificate;
    if (generate) {
        const auto tls = !paths.ssl.empty() && release_features(source).at("certificates") == true ?
            paths.ssl / "hub/staged" : paths.hub / "tls";
        certificate = EndpointCertificate{tls / "fullchain.pem", tls / "privkey.pem", false};
    }
    const auto adcs = old_hub.value("port", "1512");
    const auto adc = old_hub.value("adc_port", default_adc_port(web.port, adcs));
    HubEndpoint hub{{hub_domain, web.bind, web.bind, adcs, certificate->chain.string(), certificate->key.string()},
        adc, resolve_bind_ipv6("auto")};
    validate_listener_conflicts(web_endpoint, hub);
    return {std::move(web_endpoint), std::move(hub), *certificate, generate};
}

Json browser_result(const InstallSettings& settings, bool public_trust) {
    const auto& hub = settings.hub;
    auto adcs = "adcs://" + hub.domain + ':' + hub.port;
    if (!public_trust) {
        adcs += "/?kp=SHA256/" + certificate_pin(hub.fullchain);
    }
    return {{"state", "done"}, {"message", "Instalacja zakończona"},
            {"webadmin", origin(settings.web_scheme, settings.web.domain, settings.web.port)}, {"adcs", adcs},
            {"adc", hub.adc_port == "none" ? Json(nullptr) : Json("adc://" + hub.domain + ':' + hub.adc_port)}};
}

void run_web_install(const fs::path& source, const fs::path& support, const Strings& additional_sources,
                     const std::string& port) {
    require_install_host("Uruchom instalator jako root na Debianie lub Ubuntu z systemd");
    require(::isatty(STDIN_FILENO), "Uruchom instalator w terminalu, aby wybrać protokół i odbierać status");
    for (const auto* package : {"apache2", "mariadb-server", "mariadb-client"}) {
        require(package_installed(package), std::string("Brak wymaganego pakietu ") + package);
    }
    const InstallLock lock;
    install_packages(missing_packages(true));
    std::vector<fs::path> checkouts{source};
    for (const auto& directory : additional_sources) {
        checkouts.push_back(approved_checkout(directory));
    }
    std::map<std::string, std::pair<fs::path, Json>> releases;
    Json choices = Json::array();
    Json versions = Json::array();
    Json adc_password_versions = Json::array();
    for (const auto& checkout : checkouts) {
        const auto manifest = read_upgrade_manifest(checkout);
        const auto version = manifest.at("version").get<std::string>();
        require(releases.emplace(version, std::pair{checkout, manifest}).second, "Ta sama wersja występuje w kilku katalogach");
        choices.push_back({{"version", version}, {"source", checkout.string()}});
        versions.push_back(version);
        if (release_features(checkout).at("owner_adc_password") == true) {
            adc_password_versions.push_back(version);
        }
    }
    const auto web = web_terminal_settings();
    const auto saved = read_owned(installer_record);
    auto installed = saved ? read_json(*saved) : Json(nullptr);
    Json previous_domain;
    std::string hub_domain = web.domain;
    Json public_installation;
    if (saved) {
        validate_installation_record(installed);
        previous_domain = installed.at("plan").at("webadmin").at("domain");
        hub_domain = installed.at("plan").at("hub").at("domain").get<std::string>();
        public_installation = {{"plan", installed.at("plan")}};
    }
    const Json options{{"web_domain", web.domain}, {"hub_domain", hub_domain}, {"previous_web_domain", previous_domain},
        {"scheme", web.scheme}, {"can_upgrade", saved.has_value()}, {"versions", versions},
        {"adc_password_versions", adc_password_versions},
        {"hub_home_base", "/var/lib/dc24h.eu"}, {"default_hub_name", default_hub_label},
        {"max_hub_name_bytes", text::max_hub_name_bytes}};
    const Json context{{"domain", web.domain}, {"installed", public_installation}, {"releases", choices}};
    const WorkDirectory workspace("/run", "dc24h-setup-");
    const auto* group = ::getgrnam("www-data");
    require(group != nullptr, "Brak grupy Apache www-data");
    const auto gid = group->gr_gid;
    require(::chown(workspace.path.c_str(), 0, gid) == 0 && ::chmod(workspace.path.c_str(), 0750) == 0,
            "Nie można ustawić uprawnień katalogu instalatora WWW");
    const auto socket = workspace.path / "setup.sock";
    const auto token = private_token();
    SetupPortal portal(support, socket, source / "scripts/web-installer", token, options, context);
    require(::chown(socket.c_str(), 0, gid) == 0 && ::chmod(socket.c_str(), 0660) == 0,
            "Nie można ustawić uprawnień gniazda instalatora WWW");
    SetupApacheSite site(web, socket, port);
    try {
        portal.start(site.origin());
        std::cout << "Otwórz instalator " << site.origin() << "/\nKod instalatora " << token << std::endl;
        const auto form = portal.wait_for_form();
        const auto& [selected, manifest] = releases.at(form.at("release").get<std::string>());
        const WorkDirectory work("/var/tmp", "dc24h-deploy-");
        const auto result = deploy(support, portal, web, form, selected, manifest, installed, work.path);
        std::cout << "WebAdmin " << result.at("webadmin").get<std::string>() << "\nADCS "
                  << result.at("adcs").get<std::string>() << '\n';
        if (!result.at("adc").is_null()) {
            std::cout << "ADC " << result.at("adc").get<std::string>() << '\n';
        }
        std::cout << std::flush;
        portal.finish(result);
    } catch (const std::exception& error) {
        recover_from_interrupt();
        const auto* displayable = dynamic_cast<const upgrade::Error*>(&error);
        portal.finish({{"state", "failed"}, {"message", displayable ? error.what() :
            "Instalacja nie powiodła się. Szczegóły są w terminalu."}});
        throw;
    }
    site.close();
}

} // namespace dc24h::installer
