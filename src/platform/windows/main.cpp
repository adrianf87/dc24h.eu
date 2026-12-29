#include "hub.hpp"
#include "dc24h/platform/inet.hpp"
#include "dc24h/platform/windows.hpp"
#include "dc24h/version.hpp"
#ifdef DC24H_WINDOWS_DATABASE
#include "dc24h/accounts/adc_authentication.hpp"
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
constexpr wchar_t service_name[] = L"dc24h";
enum class Mode { run, check_config, migrate, database_status, check_database };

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

int execute(Mode mode) {
    WSADATA data{};
    if (WSAStartup(MAKEWORD(2, 2), &data)) { throw std::runtime_error("Winsock initialization failed"); }
    struct Cleanup { ~Cleanup() { WSACleanup(); } } cleanup;
    auto settings = load_settings(config_file);
    settings.database.shutdown = shutdown_source.get_token();
    if (mode == Mode::check_config) {
        std::cout << "Configuration OK\n";
        return 0;
    }
#ifdef DC24H_WINDOWS_DATABASE
    if (settings.database.enabled) {
        if (mode != Mode::run) {
            settings.database.deadline = std::chrono::steady_clock::now() + std::chrono::seconds(settings.database.timeout);
        }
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
        const auto schema = database::inspect_migrations(db);
        if (mode == Mode::database_status) {
            std::cout << "Database schema version=" << schema.current_version << " latest=" << schema.latest_version
                      << " pending=" << schema.pending << " dirty=" << (schema.dirty ? "yes" : "no") << '\n';
            return schema.dirty ? 1 : 0;
        }
        if (schema.dirty || schema.pending || schema.current_version != 14) {
            throw std::runtime_error("MariaDB requires a clean version 14 schema");
        }
        settings.login.bans = bans::Repository(db).load(bans::Directory::now());
        if (!settings.account_key.empty()) {
            settings.login.authentication = accounts::AdcAuthenticationDirectory::load(
                db, accounts::AdcSecretKey::load(settings.account_key), settings.configuration.max_accounts,
                settings.configuration.require_tls);
            settings.login.moderation = std::make_shared<admin::LiveModeration>();
        }
    }
#endif
    if (mode != Mode::run) { throw std::runtime_error("This command requires a configured database"); }
    logging::Logger logger(settings.logging);
    logger.info("Starting dc24h.eu");
    logger.event_json(logging::JsonCategory::hub, "hub_starting", {{"version", version}});
    try { run(settings, logger, shutdown_source.get_token(), ready); }
    catch (...) {
        logger.error("Hub failure");
        logger.event_json(logging::JsonCategory::hub, "hub_failed");
        throw;
    }
    logger.info("Core stopped");
    logger.event_json(logging::JsonCategory::hub, "hub_stopped", {{"outcome", "completed"}});
    return 0;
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
    if (argc == 4 && std::wstring_view(argv[1]) == L"--gateway-read") {
        const std::wstring_view route = argv[2];
        const std::pair<std::wstring_view, ApiOperation> operations[]{
            {L"status", ApiOperation::status}, {L"users", ApiOperation::users},
            {L"ready", ApiOperation::ready}, {L"maxmind", ApiOperation::maxmind_status},
        };
        for (const auto& [name, operation] : operations) {
            if (route == name) {
                const auto response = call_gateway_api(utf8(argv[3]), operation);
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
        if (arg == L"--config" && config_file.empty() && ++i < argc) { config_file = utf8(argv[i]); }
        else if (arg == L"--service") { as_service = true; }
        else if (arg == L"--check-config" && mode == Mode::run) { mode = Mode::check_config; }
        else if (arg == L"--migrate" && mode == Mode::run) { mode = Mode::migrate; }
        else if (arg == L"--database-status" && mode == Mode::run) { mode = Mode::database_status; }
        else if (arg == L"--check-database" && mode == Mode::run) { mode = Mode::check_database; }
        else if (arg == L"--stop-on-stdin") { stdin_stop = true; }
        else {
            std::cerr << "Usage: dc24h.exe [--config FILE] [--service|--stop-on-stdin|--check-config|--migrate|"
                         "--database-status|--check-database] | [--status|--users|--ready|--reload-tls] TOKEN_FILE | "
                         "--gateway-read status|users|ready|maxmind TOKEN_FILE | --version\n";
            return 2;
        }
    }
    if (as_service) {
        if (config_file.empty() || mode != Mode::run || stdin_stop) { invalid(); }
        SERVICE_TABLE_ENTRYW table[]{{const_cast<wchar_t*>(service_name), service_main}, {nullptr, nullptr}};
        return StartServiceCtrlDispatcherW(table) ? 0 : 1;
    }
    if (!SetConsoleCtrlHandler(console, TRUE)) { throw std::runtime_error("Cannot install console stop handler"); }
    std::jthread watcher;
    if (stdin_stop) {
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
