#include "hub.hpp"
#include "dc24h/platform/inet.hpp"
#include "dc24h/platform/windows.hpp"
#include "dc24h/text/public_text.hpp"
#include "dc24h/version.hpp"
#ifdef DC24H_WINDOWS_DATABASE
#include "dc24h/accounts/adc_authentication.hpp"
#include "dc24h/bans/repository.hpp"
#endif

#include <nlohmann/json.hpp>
#include <filesystem>
#include <iostream>
#include <set>

namespace dc24h::windows {
namespace {
using nlohmann::json;
std::stop_source shutdown_source;
SERVICE_STATUS_HANDLE service{};
std::mutex service_mutex;
std::string config_file;
constexpr wchar_t service_name[] = L"dc24h";

[[noreturn]] void invalid() { throw std::invalid_argument("Invalid Windows hub configuration"); }

void keys(const json& object, std::initializer_list<std::string_view> allowed) {
    if (!object.is_object()) { invalid(); }
    for (const auto& [key, value] : object.items()) {
        if (std::find(allowed.begin(), allowed.end(), key) == allowed.end()) { invalid(); }
    }
}

unsigned short number(const json& object, const char* name, unsigned short fallback) {
    if (!object.contains(name)) { return fallback; }
    const auto& value = object.at(name);
    if (!value.is_number_unsigned() || value > 65535) { invalid(); }
    return value.get<unsigned short>();
}

Settings configure() {
    namespace fs = std::filesystem;
    Settings settings;
    settings.login.anti_flood.emplace();
    if (config_file.empty()) { return settings; }
    const auto directory = fs::absolute(wide(config_file)).parent_path();
    // Reject duplicate keys, including duplicates in the database profile.
    std::vector<std::set<std::string>> names;
    const auto cfg = json::parse(read_file(config_file, 65536, false), [&](int, json::parse_event_t event, json& value) {
        if (event == json::parse_event_t::object_start) { names.emplace_back(); }
        if (event == json::parse_event_t::key && !names.back().insert(value.get<std::string>()).second) { invalid(); }
        if (event == json::parse_event_t::object_end) { names.pop_back(); }
        return true;
    });
    keys(cfg, {"address", "adc_port", "adcs_port", "certificate", "private_key", "hub_name", "api_token_file",
               "tls_timeout_seconds", "max_connections", "database"});
    const auto path = [&](const json& object, const char* name) {
        return object.contains(name) ? utf8((directory / wide(object.at(name).get<std::string>())).native()) : std::string{};
    };
    settings.address = cfg.value("address", settings.address);
    in_addr ipv4{};
    in6_addr ipv6{};
    if (settings.address.find('\0') != std::string::npos ||
        (inet_pton(AF_INET, settings.address.c_str(), &ipv4) != 1 &&
         (inet_pton(AF_INET6, settings.address.c_str(), &ipv6) != 1 || IN6_IS_ADDR_V4MAPPED(&ipv6)))) { invalid(); }
    settings.adc_port = number(cfg, "adc_port", settings.adc_port);
    settings.adcs_port = number(cfg, "adcs_port", 0);
    settings.certificate = path(cfg, "certificate");
    settings.private_key = path(cfg, "private_key");
    if (settings.adc_port == settings.adcs_port || bool(settings.adcs_port) != !settings.certificate.empty() ||
        bool(settings.adcs_port) != !settings.private_key.empty()) { invalid(); }
    settings.login.connections = number(cfg, "max_connections", 1024);
    if (!settings.login.connections) { invalid(); }
    auto& name = settings.login.hub_profile.name;
    name = cfg.value("hub_name", name);
    if (!text::valid_hub_name(name)) { invalid(); }
    settings.api_token = path(cfg, "api_token_file");
    settings.limits.tls_handshake_timeout = std::chrono::seconds(number(cfg, "tls_timeout_seconds", 10));
    security::validate(settings.limits);
    if (cfg.contains("database")) {
#ifdef DC24H_WINDOWS_DATABASE
        const auto& db = cfg.at("database");
        keys(db, {"port", "name", "user", "password_file", "account_key_file"});
        auto& options = settings.database;
        options.enabled = true;
        options.host = "127.0.0.1";
        options.socket.clear();
        options.port = number(db, "port", 3306);
        options.name = db.at("name").get<std::string>();
        options.user = db.at("user").get<std::string>();
        options.password_file = path(db, "password_file");
        options.shutdown = shutdown_source.get_token();
        database::validate(options);
        settings.account_key = path(db, "account_key_file");
        if (!settings.account_key.empty() && !settings.adcs_port) { invalid(); }
#else
        throw std::runtime_error("This hub was built without MariaDB");
#endif
    }
    return settings;
}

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

void execute(bool migrate) {
    WSADATA data{};
    if (WSAStartup(MAKEWORD(2, 2), &data)) { throw std::runtime_error("Winsock initialization failed"); }
    struct Cleanup { ~Cleanup() { WSACleanup(); } } cleanup;
    auto settings = configure();
#ifdef DC24H_WINDOWS_DATABASE
    if (settings.database.enabled) {
        database::Connection db(settings.database);
        if (migrate) {
            std::cout << "Applied migrations " << database::migrate(db) << std::endl;
            return;
        }
        const auto schema = database::inspect_migrations(db);
        if (schema.dirty || schema.pending || schema.current_version != 14) {
            throw std::runtime_error("MariaDB requires a clean version 14 schema");
        }
        settings.login.bans = bans::Repository(db).load(bans::Directory::now());
        if (!settings.account_key.empty()) {
            settings.login.authentication = accounts::AdcAuthenticationDirectory::load(
                db, accounts::AdcSecretKey::load(settings.account_key));
        }
    }
#endif
    if (migrate) { throw std::runtime_error("Migration requires a configured database"); }
    run(settings, shutdown_source.get_token(), ready);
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
    try { execute(false); }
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
    bool as_service{}, migrate{}, stdin_stop{};
    for (int i = 1; i < argc; ++i) {
        const std::wstring_view arg = argv[i];
        if (arg == L"--version" && argc == 2) { std::cout << "dc24h.eu " << version << '\n'; return 0; }
        if (arg == L"--status" && argc == 3) { std::cout << read_status(utf8(argv[2])) << '\n'; return 0; }
        if (arg == L"--config" && config_file.empty() && ++i < argc) { config_file = utf8(argv[i]); }
        else if (arg == L"--service") { as_service = true; }
        else if (arg == L"--migrate") { migrate = true; }
        else if (arg == L"--stop-on-stdin") { stdin_stop = true; }
        else {
            std::cerr << "Usage: dc24h.exe [--config FILE] [--service|--migrate|--stop-on-stdin] | --status TOKEN_FILE | --version\n";
            return 2;
        }
    }
    if (as_service) {
        if (config_file.empty() || migrate || stdin_stop) { invalid(); }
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
    execute(migrate);
    return 0;
}
} // namespace
} // namespace dc24h::windows

int wmain(int argc, wchar_t** argv) {
    try { return dc24h::windows::entry(argc, argv); }
    catch (const nlohmann::json::exception&) { std::cerr << "Invalid Windows configuration JSON\n"; }
    catch (const std::exception& error) { std::cerr << error.what() << '\n'; }
    return 1;
}
