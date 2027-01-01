#include "hub.hpp"
#include "dc24h/adcs/tls.hpp"
#include "dc24h/configuration/configuration.hpp"
#include "dc24h/platform/inet.hpp"
#include "dc24h/platform/windows.hpp"
#include "dc24h/version.hpp"
#ifdef DC24H_WINDOWS_DATABASE
#include "dc24h/accounts/adc_authentication.hpp"
#include "dc24h/audit/repository.hpp"
#include "dc24h/bans/repository.hpp"
#endif

#include <nlohmann/json.hpp>
#include <iostream>

namespace dc24h::windows {
namespace {
std::stop_source shutdown_source;
SERVICE_STATUS_HANDLE service{};
std::mutex service_mutex;
std::string config_file;
std::string database_archive;
std::vector<std::string> hub_arguments{"dc24h.exe"};
bool foreground_fixture{};
constexpr wchar_t service_name[] = L"dc24h";
enum class Mode {
    run, check_config, show_configuration, help, migrate, database_status, check_database, backup, restore, verify_backup
};

[[noreturn]] void invalid() { throw std::invalid_argument("Invalid Windows hub configuration"); }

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

void finish_restart(const RestartAudit& record, bool succeeded) noexcept {
#ifdef DC24H_WINDOWS_DATABASE
    try {
        auto options = record.database;
        options.shutdown = {};
        options.deadline = std::chrono::steady_clock::now() + std::chrono::seconds(options.timeout);
        database::Connection connection(options);
        audit::Repository(connection).finish_service(record.event, record.actor, succeeded);
    } catch (const std::exception&) {
        logging::report_diagnostic("Hub restart audit outcome unavailable", true);
    }
#else
    (void)record;
    (void)succeeded;
#endif
}

std::optional<RestartRequest> run_cycle(const Settings& settings, std::optional<RestartAudit>& activating,
                                       std::optional<Settings>& fallback) {
    logging::Logger logger(settings.logging);
    logger.info("Starting dc24h.eu");
    logger.event_json(logging::JsonCategory::hub, "hub_starting", {{"version", version}});
    try {
        auto restart = run(settings, logger, shutdown_source.get_token(), [&] {
            if (activating) {
                finish_restart(*activating, !shutdown_source.stop_requested());
                activating.reset();
                fallback.reset();
            }
            ready();
        }, [] { return read_settings(); });
        if (restart) {
            logger.info("Restarting dc24h.eu");
            logger.event_json(logging::JsonCategory::hub, "hub_restarting", {{"audit_id", restart->audit.event}});
        } else {
            logger.info("Core stopped");
            logger.event_json(logging::JsonCategory::hub, "hub_stopped", {{"outcome", "completed"}});
        }
        return restart;
    }
    catch (...) {
        logger.error("Hub failure");
        logger.event_json(logging::JsonCategory::hub, "hub_failed");
        throw;
    }
}

int run_hub(Settings settings) {
    const auto stop = shutdown_source.get_token();
    std::optional<Settings> fallback;
    std::optional<RestartAudit> activating;
    while (!stop.stop_requested()) {
        try {
            auto restart = run_cycle(settings, activating, fallback);
            if (!restart) { break; }
            fallback.emplace(std::move(settings));
            if (const auto& live = restart->fallback_preferences) {
                fallback->idle_timeout = live->idle_timeout;
                fallback->login.chat = live->chat_policy;
                fallback->login.welcome_text = live->welcome;
                fallback->login.motd_text = live->motd;
            }
            settings = std::move(restart->settings);
            activating.emplace(std::move(restart->audit));
            if (settings.protocol_configuration && settings.editable_profile && settings.editable_hublist) {
                configuration::reload_hub_files(*settings.protocol_configuration, *settings.editable_profile, *settings.editable_hublist);
                settings.login.hub_profile = *settings.editable_profile->get();
                settings.login.hublist = settings.editable_hublist->get();
            }
            prepare_runtime_settings(settings);
        } catch (const std::exception&) {
            if (!activating || !fallback) { throw; }
            finish_restart(*activating, false);
            activating.reset();
            if (stop.stop_requested()) { break; }
            logging::report_diagnostic("Hub restart failed. Restoring previous startup settings.", true);
            settings = std::move(*fallback);
            fallback.reset();
        }
    }
    if (activating) { finish_restart(*activating, false); }
    return 0;
}

int execute(Mode mode) {
    WSADATA data{};
    if (WSAStartup(MAKEWORD(2, 2), &data)) { throw std::runtime_error("Winsock initialization failed"); }
    struct Cleanup { ~Cleanup() { WSACleanup(); } } cleanup;
    auto settings = read_settings(mode == Mode::run || mode == Mode::check_config);
    if (mode == Mode::run) {
        prepare_runtime_settings(settings);
        return run_hub(std::move(settings));
    }
    if (mode == Mode::check_config) {
#ifdef DC24H_WINDOWS_DATABASE
        if (!settings.account_key.empty()) { (void)accounts::AdcSecretKey::load(settings.account_key); }
#endif
        if (!settings.adcs_listeners.empty()) {
            (void)adcs::Context(settings.certificate, settings.private_key, settings.tls_reload_hostname,
                shutdown_source.get_token());
        }
        std::cout << "Configuration OK\n";
        return 0;
    }
    if (mode == Mode::show_configuration) {
        std::cout << api::configuration_json(settings.configuration) << '\n';
        return 0;
    }
    if (mode == Mode::help) {
        std::cout << i18n::help(settings.logging.language);
        std::cout << "\nWindows service: --config FILE --service\n"
                     "Private monitoring: --status|--users|--ready|--reload-tls TOKEN_FILE\n";
        return 0;
    }
    if (mode == Mode::verify_backup) {
        const auto report = database::verify_backup(database_archive);
        std::cout << i18n::translate("Database backup verified schema=", settings.logging.language)
                  << report.schema_version << " bytes=" << report.bytes << " rows=" << report.application_rows << '\n';
        return std::cout.flush() ? 0 : 1;
    }
#ifdef DC24H_WINDOWS_DATABASE
    if (settings.database.enabled) {
        settings.database.deadline = std::chrono::steady_clock::now() + std::chrono::seconds(settings.database.timeout);
        database::Connection db(settings.database);
        if (mode == Mode::migrate) {
            std::cout << "Applied migrations " << database::migrate(db) << std::endl;
            return 0;
        }
        if (mode == Mode::check_database) {
            db.ping();
            std::cout << "Database connection OK\n";
            return 0;
        }
        if (mode == Mode::backup) {
            const auto report = database::backup(db, database_archive);
            std::cout << i18n::translate("Database backup written bytes=", settings.logging.language)
                      << report.bytes << '\n';
            return 0;
        }
        if (mode == Mode::restore) {
            const auto report = database::restore(db, database_archive);
            std::cout << i18n::translate("Database backup restored rows=", settings.logging.language)
                      << report.rows << '\n';
            return 0;
        }
        const auto schema = database::inspect_migrations(db);
        std::cout << "Database schema version=" << schema.current_version << " latest=" << schema.latest_version
                  << " pending=" << schema.pending << " dirty=" << (schema.dirty ? "yes" : "no") << '\n';
        return schema.dirty ? 1 : 0;
    }
#endif
    throw std::runtime_error("This command requires a configured database");
}

DWORD WINAPI control(DWORD code, DWORD, void*, void*) {
    if (code == SERVICE_CONTROL_INTERROGATE) { return NO_ERROR; }
    if (code != SERVICE_CONTROL_STOP && code != SERVICE_CONTROL_SHUTDOWN) { return ERROR_CALL_NOT_IMPLEMENTED; }
    std::lock_guard lock(service_mutex);
    report(SERVICE_STOP_PENDING);
    shutdown_source.request_stop();
    return NO_ERROR;
}

void WINAPI service_main(DWORD, wchar_t**) {
    service = RegisterServiceCtrlHandlerExW(service_name, control, nullptr);
    if (!service) { return; }
    report(SERVICE_START_PENDING);
    DWORD result = NO_ERROR;
    try { (void)execute(Mode::run); }
    catch (...) { result = ERROR_EXCEPTION_IN_SERVICE; }
    std::lock_guard lock(service_mutex);
    report(SERVICE_STOPPED, result);
}

BOOL WINAPI console(DWORD code) {
    if (code != CTRL_C_EVENT && code != CTRL_BREAK_EVENT && code != CTRL_CLOSE_EVENT) { return FALSE; }
    shutdown_source.request_stop();
    return TRUE;
}

int entry(int argc, wchar_t** argv) {
    const std::wstring_view command = argc > 1 ? argv[1] : L"";
    if (argc == 4 && (command == L"--gateway-read" || command == L"--remote-read")) {
        const bool remote = command == L"--remote-read";
        const std::wstring_view route = argv[2];
        const std::pair<std::wstring_view, ApiOperation> operations[]{
            {L"status", ApiOperation::status}, {L"users", ApiOperation::users},
            {L"ready", ApiOperation::ready}, {L"maxmind", ApiOperation::maxmind_status},
        };
        for (const auto& [name, operation] : operations) {
            if (route == name) {
                if (remote && operation != ApiOperation::status && operation != ApiOperation::ready) { return 2; }
                const auto token = utf8(argv[3]);
                const auto response = remote ? call_remote_api(token, operation) : call_gateway_api(token, operation);
                std::cout << response << '\n';
                return response.starts_with("{\"error\":") ? 1 : 0;
            }
        }
        return 2;
    }
    if (argc == 3) {
        const std::wstring_view arg = argv[1];
        const std::pair<std::wstring_view, ApiOperation> operations[]{
            {L"--status", ApiOperation::status}, {L"--users", ApiOperation::users},
            {L"--ready", ApiOperation::ready}, {L"--reload-tls", ApiOperation::reload_tls},
        };
        for (const auto& [flag, operation] : operations) {
            if (arg == flag) {
                const auto response = call_api(utf8(argv[2]), operation);
                std::cout << response << '\n';
                return response.starts_with("{\"error\":") ? 1 : 0;
            }
        }
    }
    bool as_service{}, stdin_stop{};
    auto mode = Mode::run;
    for (int i = 1; i < argc; ++i) {
        const std::wstring_view arg = argv[i];
        if (arg == L"--version" && argc == 2) { std::cout << "dc24h.eu " << version << '\n'; return 0; }
        if (arg == L"--config") {
            const std::wstring_view path = i + 1 < argc ? argv[i + 1] : L"";
            if (!config_file.empty() || path.empty() || path.starts_with(L"--")) {
                throw std::invalid_argument("Provide --config only once with a file");
            }
            config_file = utf8(path);
            ++i;
        }
        else if (arg == L"--service") { as_service = true; }
        else if (arg == L"--check-config" && mode == Mode::run) { mode = Mode::check_config; }
        else if ((arg == L"--migrate" || arg == L"--migrate-database") && mode == Mode::run) { mode = Mode::migrate; }
        else if (arg == L"--database-status" && mode == Mode::run) { mode = Mode::database_status; }
        else if (arg == L"--check-database" && mode == Mode::run) { mode = Mode::check_database; }
        else if (arg == L"--show-configuration" && mode == Mode::run) { mode = Mode::show_configuration; }
        else if (arg == L"--help" && mode == Mode::run) { mode = Mode::help; }
        else if ((arg == L"--backup-database" || arg == L"--restore-database" || arg == L"--verify-database-backup") &&
                 mode == Mode::run &&
                 i + 1 < argc && !std::wstring_view(argv[i + 1]).starts_with(L"--")) {
            database_archive = utf8(argv[++i]);
            if (arg == L"--backup-database") { mode = Mode::backup; }
            else if (arg == L"--restore-database") { mode = Mode::restore; }
            else { mode = Mode::verify_backup; }
        }
        else if (arg == L"--stop-on-stdin") { stdin_stop = true; }
        else { hub_arguments.push_back(utf8(arg)); }
    }
    if (as_service) {
        if (config_file.empty() || mode != Mode::run || stdin_stop) { invalid(); }
        SERVICE_TABLE_ENTRYW table[]{{const_cast<wchar_t*>(service_name), service_main}, {nullptr, nullptr}};
        return StartServiceCtrlDispatcherW(table) ? 0 : 1;
    }
    if (!SetConsoleCtrlHandler(console, TRUE)) { throw std::runtime_error("Cannot install console stop handler"); }
    std::jthread watcher;
    if (stdin_stop) {
        foreground_fixture = true;
        watcher = std::jthread([](std::stop_token stop) {
            DWORD available{};
            while (!stop.stop_requested()) {
                if (!PeekNamedPipe(GetStdHandle(STD_INPUT_HANDLE), nullptr, 0, nullptr, &available, nullptr) || available) {
                    shutdown_source.request_stop();
                    break;
                }
                Sleep(25);
            }
        });
    }
    return execute(mode);
}
} // namespace
} // namespace dc24h::windows

int wmain(int argc, wchar_t** argv) {
    try { return dc24h::windows::entry(argc, argv); }
    catch (const nlohmann::json::exception&) { std::cerr << "Invalid Windows configuration JSON\n"; }
    catch (const std::exception& error) { std::cerr << error.what() << '\n'; }
    return 1;
}
