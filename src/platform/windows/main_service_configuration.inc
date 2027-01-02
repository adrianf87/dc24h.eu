void report(DWORD state, DWORD result = NO_ERROR) {
    SERVICE_STATUS status{};
    status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    status.dwCurrentState = state;
    status.dwControlsAccepted = state == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN : 0;
    status.dwWin32ExitCode = result;
    if (state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING) {
        status.dwCheckPoint = 1;
        status.dwWaitHint = 30000;
    }
    SetServiceStatus(service, &status);
}

void ready() {
    if (service) {
        std::lock_guard lock(service_mutex);
        if (!shutdown_source.stop_requested()) { report(SERVICE_RUNNING); }
    } else {
        std::cout << "dc24h.eu " << version << " ready" << std::endl;
    }
}

Settings read_settings(bool environment = true) {
    auto settings = load_settings(config_file, hub_arguments, environment);
    settings.live_same_user = foreground_fixture;
    settings.database.shutdown = shutdown_source.get_token();
    return settings;
}

void prepare_runtime_settings(Settings& settings) {
#ifdef DC24H_WINDOWS_DATABASE
    if (settings.database.enabled) {
        database::Connection db(settings.database);
        const auto schema = database::inspect_migrations(db);
        if (schema.dirty || schema.pending || schema.current_version != schema.latest_version) {
            throw std::runtime_error("MariaDB requires the current, clean schema");
        }
        settings.login.bans = bans::Repository(db).load(bans::Directory::now());
        settings.database_checked_at = std::chrono::system_clock::now();
        if (!settings.account_key.empty()) {
            settings.login.authentication = accounts::AdcAuthenticationDirectory::load(
                db, accounts::AdcSecretKey::load(settings.account_key), settings.configuration.max_accounts,
                settings.configuration.require_tls);
            settings.login.moderation = std::make_shared<admin::LiveModeration>();
        }
    }
#else
    (void)settings;
#endif
}
