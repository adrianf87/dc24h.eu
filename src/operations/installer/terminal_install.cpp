#include "deployment.hpp"

#include "client.hpp"
#include "release.hpp"
#include "support.hpp"
#include "web_database.hpp"

#include <iostream>
#include <sstream>

namespace dc24h::installer {
namespace {
Json backup_existing_database(const DatabaseSettings& db) {
    ensure_backup_directory();
    const WorkDirectory work(backup_directory, ".dc24h-preinstall-");
    const auto config = work.path / "client.cnf";
    const Json connection{{"config", config.string()}, {"name", db.name}, {"socket", db.socket},
                          {"host", db.host}, {"port", db.port}};
    web_database(Json::array({"configure", connection, db.user, db.password}));
    const auto client = upgrade::schema_client(config, db.socket, db.host, db.port, check_interrupted);
    const auto sql = work.path / "database.sql";
    const auto sha = client->dump(db.name, sql);
    const auto prefix = db.name + "-preinstall-" + utc_timestamp("%Y%m%d-%H%M%S");
    auto target = backup_directory / (prefix + ".sql");
    for (unsigned number = 1; ::link(sql.c_str(), target.c_str()) != 0; ++number) {
        require(errno == EEXIST, "Cannot publish pre-install database backup");
        target = backup_directory / (prefix + '-' + std::to_string(number) + ".sql");
    }
    sync_directory(backup_directory);
    return {{"path", target.string()}, {"sha256", sha}, {"size", fs::file_size(sql)}};
}

std::pair<Json, Json> prepare_existing_database(const Json& record, const InstallSettings& settings, bool interactive) {
    const auto db = settings.admin();
    const auto inspection = database_operation("--inspect-db", db, {{"installation_id", record.at("id")}});
    const auto count = [&](const char* key) { return inspection.at(key).get<unsigned long long>(); };
    if (inspection.at("exists") != true || inspection.at("is_same_installation") == true ||
        count("table_count") + count("view_count") + count("routine_count") + count("event_count") == 0) {
        return {};
    }
    std::cout << "Existing database " << db.name << " contains " << count("table_count") << " tables, "
              << count("view_count") << " views, " << count("routine_count") << " routines, and " << count("event_count")
              << " events.\n";
    const bool has_accounts = inspection.at("has_dc24h_accounts") == true;
    bool import = settings.import_existing_users;
    if (!settings.reset_database) {
        require(interactive, "Set MARIADB_RESET_EXISTING=true to back up and recreate the nonempty database.");
        require(confirm("Back up and wipe all existing objects in " + db.name),
                "Installation cancelled before modifying existing data.");
        import = has_accounts && count("non_owner_accounts") > 0 &&
            confirm("Import existing non-owner dc24h users into the new database", true);
    }
    const auto backup = backup_existing_database(db);
    std::cout << "Pre-install database backup " << backup.at("path").get<std::string>() << " (sha256="
              << backup.at("sha256").get<std::string>() << ")\n";
    const auto users = import && has_accounts ? database_operation("--export-users", db) : Json(nullptr);
    database_operation("--clear-db", db);
    return {backup, users};
}
} // namespace

std::string bootstrap_configuration(const fs::path& source, const Json& record, const InstallSettings& settings,
                                    const BootstrapOptions& options) {
    Fields fields;
    std::istringstream input(read_file(source / "config/stage4-webadmin-bootstrap.env.example"));
    for (std::string line; std::getline(input, line);) {
        if (!line.empty() && line.front() != '#') {
            const auto separator = line.find('=');
            require(separator != line.npos, "Invalid Stage IV bootstrap template");
            fields.emplace(line.substr(0, separator), line.substr(separator + 1));
        }
    }
    const auto id = record.at("id").get<std::string>();
    const auto& db = settings.db;
    const auto& web = settings.web;
    const auto existing = options.existing_database_account;
    const auto hub_owner = existing && !options.keep_owners ? settings.webadmin_owner : settings.hub_owner;
    const Fields overrides{
        {"STAGE4_ENVIRONMENT", "production"}, {"MARIADB_DATABASE", db.name}, {"MARIADB_APPROVED_DATABASE", db.name},
        {"MARIADB_HOST", db.host}, {"MARIADB_PORT", db.port}, {"MARIADB_SOCKET", db.socket},
        {"MARIADB_ROOT_USERNAME", existing ? db.user : settings.db_admin},
        {"MARIADB_ROOT_PASSWORD", existing ? db.password : settings.db_admin_password},
        {"MARIADB_APP_USERNAME", existing ? db.user : "dc24h_" + id.substr(0, 8) + "_production"},
        {"MARIADB_APP_PASSWORD", existing ? db.password : record.at("web_password").get<std::string>()},
        {"MARIADB_HUB_USERNAME", db.user}, {"MARIADB_HUB_PASSWORD", db.password},
        {"MARIADB_HUB_UPDATE_PASSWORD", options.update_hub_password ? "true" : "false"},
        {"ADMIN_USERNAME", settings.webadmin_owner}, {"ADMIN_EMAIL", settings.admin_email},
        {"ADMIN_INITIAL_PASSWORD", settings.webadmin_password},
        {"HUB_OWNER_USERNAME", hub_owner},
        {"HUB_OWNER_PASSWORD", existing ? (options.keep_owners ? "" : settings.webadmin_password) : settings.hub_owner_password},
        {"SMTP_PASSWORD", settings.smtp_password}, {"WEBADMIN_HOST", web.domain},
        {"WEBADMIN_PUBLIC_PORT", web.port}, {"WEBADMIN_BIND_IPV4", web.bind_ipv4},
        {"WEBADMIN_HTTPS", settings.web_scheme == "https" ? "true" : "false"},
        {"INSTALLATION_ID", id}, {"OWNER_ADC_CID", existing ? "" : settings.hub_owner_cid}
    };
    for (const auto& values : {std::cref(overrides), std::cref(settings.smtp)}) {
        for (const auto& [key, value] : values.get()) {
            fields[key] = value;
        }
    }
    if (fields.contains("HUB_OWNER_ADC_PASSWORD")) {
        fields["HUB_OWNER_ADC_PASSWORD"] = options.keep_owners ? "" : settings.hub_owner_adc_password;
    }
    if (existing) {
        fields["MARIADB_EXISTING_USER"] = "true";
        fields["HUB_OWNER_SHARED"] = settings.webadmin_owner == hub_owner ? "true" : "false";
        fields["KEEP_OWNERS"] = options.keep_owners ? "true" : "false";
        if (options.keep_owners && !settings.smtp.empty()) {
            fields["SMTP_REPLACE"] = "true";
        }
    }
    if (settings.hub_home) {
        fields["HUB_HOME"] = *settings.hub_home;
    }
    std::string body;
    for (const auto& [key, value] : fields) {
        require(value.find_first_of("\r\n") == value.npos && value.find('\0') == value.npos,
                "Invalid Stage IV bootstrap value for " + key);
        body += key + '=' + value + '\n';
    }
    return body;
}

void bootstrap(const fs::path& source, const Json& record, const InstallSettings& settings, const BootstrapOptions& options) {
    const auto body = bootstrap_configuration(source, record, settings, options);
    CommandOptions execution;
    execution.input = body;
    // Allow schema writes to finish before the installer handles interruption.
    execution.interruptible = false;
    run({stage4_bootstrap, "--stdin"}, execution);
}

Json database_operation(const std::string& mode, const DatabaseSettings& db, const Json& extra) {
    auto request = extra;
    request["database"] = db.connection();
    const auto body = request.dump() + '\n';
    CommandOptions options;
    options.capture = true;
    options.input = body;
    options.interruptible = mode == "--inspect-db" || mode == "--export-users";
    return read_json(run({stage4_bootstrap, mode}, options));
}

void write_credentials_file(const Json& metadata, const InstallSettings& settings, uid_t uid, gid_t gid) {
    const auto& web = settings.web;
    const auto& hub = settings.hub;
    const auto& db = settings.db;
    const auto mode = settings.smtp.at("SMTP_STARTTLS") == "false" ? "SSL/TLS (direct)" : "STARTTLS";
    std::ostringstream body;
    body << "dc24h.eu Installation Credentials - " << metadata.at("release_name").get<std::string>()
         << "\nSaved: " << utc_timestamp("%Y-%m-%d %H:%M:%S UTC")
         << "\nHub version: " << metadata.at("hub_version").get<std::string>() << " | WebAdmin version: "
         << metadata.at("webadmin_version").get<std::string>() << " | DB schema: "
         << metadata.at("db_schema_version").get<std::string>()
         << "\n\n[WebAdmin Owner]\nURL:      " << origin(settings.web_scheme, web.domain, web.port) << "\nLogin:    " << settings.webadmin_owner
         << "\nEmail:    " << settings.admin_email << "\nPassword: " << settings.webadmin_password << "\n\n";
    if (hub.adc_port != "none") {
        body << "ADC guest address: adc://" << hub.domain << ':' << hub.adc_port << "\n\n";
    }
    body << "[ADCS Hub Owner]\nAddress:  adcs://" << hub.domain << ':' << hub.port
         << "\nLogin:    " << settings.hub_owner
         << "\nCID:      " << (settings.hub_owner_cid.empty() ? "(not enrolled yet)" : settings.hub_owner_cid)
         << "\nAccount password: " << settings.hub_owner_password
         << "\nADCS password: " << (settings.hub_owner_adc_password.empty() ? "(not enrolled yet)" : settings.hub_owner_adc_password)
         << "\n\n[Hub MariaDB Account]\nTarget:   " << (db.socket.empty() ? db.host + ':' + db.port : "socket " + db.socket)
         << "\nDatabase: " << db.name << "\nLogin:    " << db.user << "\nPassword: " << db.password << "\n\n"
         << "[SMTP]\nServer:   " << settings.smtp.at("SMTP_HOST") << ':' << settings.smtp.at("SMTP_PORT")
         << " (" << mode << ")\nLogin:    " << settings.smtp.at("SMTP_USERNAME") << "\n\n"
         << "Keep this file private (mode 0600) and move it to a secure password manager.\n";
    fs::create_directories(settings.credentials_output.parent_path());
    publish(settings.credentials_output, body.str(), 0600, uid, gid, true);
}

void terminal_install(const fs::path& source, const fs::path& support, const fs::path& config, bool reset) {
    const bool interactive = config.empty();
    require_install_host("Run the installer as root from a terminal or supply --config FILE.");
    require(!interactive || ::isatty(STDIN_FILENO), "Run the installer from a terminal or supply --config FILE.");
    const auto fields = interactive ? Fields{} : parse_config_file(config);
    const auto auto_install = fields.find("INSTALL_MISSING_PACKAGES");
    const auto approved = interactive ? std::optional<bool>{} :
        std::optional(auto_install == fields.end() || parse_bool(auto_install->second, auto_install->first));
    const InstallLock lock;
    install_packages(missing_packages(approved));
    auto settings = interactive ? terminal_install_settings(detected_cpus()) :
        load_install_settings(fields, detected_cpus(), false);
    reset = reset || settings.reset_install;
    validate_node(settings.node);
    const auto meta = release_metadata(source);
    if (settings.hub_name.empty()) {
        settings.hub_name = default_hub_name(settings.hub.domain);
    }
    std::cout << "Preparing " << meta.at("release_name").get<std::string>() << '\n'
              << "WebAdmin " << origin(settings.web_scheme, settings.web.domain, settings.web.port) << ", Owner " << settings.webadmin_owner
              << "\nADCS hub adcs://" << settings.hub.domain << ':' << settings.hub.port << ", Owner " << settings.hub_owner << '\n';
    if (settings.hub.adc_port != "none") {
        std::cout << "ADC guest access adc://" << settings.hub.domain << ':' << settings.hub.adc_port << '\n';
    }
    std::cout << "Hub name " << settings.hub_name << "\nHub home " <<
        settings.hub_home.value_or("recorded location or " + default_hub_home(settings.hub_name)) << '\n'
        << "Database " << settings.db.name << " (" <<
        (settings.db.socket.empty() ? settings.db.host + ':' + settings.db.port : settings.db.socket) << "), build jobs " <<
        settings.jobs << "\nSMTP " << settings.smtp.at("SMTP_HOST") << ':' << settings.smtp.at("SMTP_PORT") << '\n';
    if (interactive && !confirm("Proceed with installation")) {
        std::cout << "Installation cancelled.\n";
        return;
    }
    if (!settings.hub_home) {
        if (exists_entry(config_directory)) {
            ensure_directory(config_directory, 0700);
        }
        const auto saved = reset ? std::nullopt : read_owned(installer_record);
        settings.hub_home = saved ? optional_string(read_json(*saved).at("plan").value("hub_home", Json(nullptr))) :
            std::optional(default_hub_home(settings.hub_name));
    }
    const InstallPaths paths(settings.hub_home);
    paths.check();
    check_install_endpoints(source, settings, reset ? InstallPaths(std::nullopt) : paths);
    const WorkDirectory build("/var/tmp", "dc24h-build-");
    build_release(source, build.path, settings.jobs);
    prepare_stage4_release(source, build.path, settings.node);
    const auto record = prepare_installation_record(installation_plan(settings), reset);
    configure_certificates(source, settings, paths);
    if (settings.db.local() || !settings.db.socket.empty()) {
        run({"systemctl", "start", "mariadb.service"});
    }
    create_hub_user(paths);
    auto files = publish_release(support, source, build.path, settings, true);
    prepare_hub_state(record, settings.db.password);
    const auto [backup, users] = prepare_existing_database(record, settings, interactive);
    BootstrapOptions options;
    options.update_hub_password = reset || settings.reset_database;
    bootstrap(source, record, settings, options);
    if (!users.is_null()) {
        const auto result = database_operation("--import-users", settings.admin(), {{"users", users}});
        std::cout << "Imported " << result.at("imported_accounts") << " accounts (" << result.at("skipped_accounts")
                  << " skipped), " << result.at("imported_credentials") << " credentials, " << result.at("imported_emails")
                  << " email addresses, " << result.at("imported_identities") << " hub identities and "
                  << result.at("imported_bans") << " bans.\n";
        if (result.at("imported_identities") > 0) {
            std::cout << "Re-enroll imported ADC passwords under the new hub key.\n";
        }
    }
    install_hub(source, settings, paths);
    if (!settings.credentials_output.empty()) {
        write_credentials_file(meta, settings);
        files.push_back({{"component", "config"}, {"installed_path", settings.credentials_output.string()},
            {"source_path", "generated:credentials-summary"}, {"is_secret", true}});
        std::cout << "Credentials summary saved to " << settings.credentials_output.string() << " (mode 0600).\n";
    }
    const auto summary = record_inventory(source, record, settings, std::move(files));
    if (!backup.is_null()) {
        std::cout << "Pre-install database backup preserved at " << backup.at("path").get<std::string>() << ".\n";
    }
    std::cout << "Recorded " << summary.at("release_name").get<std::string>() << " in MariaDB ("
              << summary.at("files_recorded") << " files).\n"
              << "Installation prepared. See doc/us/INSTALLATION.md for activation.\n";
}
} // namespace dc24h::installer
