#include "dc24h/api/accounts.hpp"
#include "dc24h/api/http.hpp"
#include "dc24h/configuration/configuration.hpp"
#include "dc24h/platform/inet.hpp"
#include "dc24h/version.hpp"
#include "private_pipe.hpp"
#include "stage4_pipe.hpp"

#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <fcntl.h>
#include <io.h>
#include <iostream>
#include <mutex>
#include <stdexcept>

namespace dc24h::windows {
namespace {
constexpr wchar_t service_name[] = L"dc24h-stage4";
constexpr unsigned int webadmin_schema_version = 11;

struct ServiceOptions {
    std::string config;
    std::wstring peer;
    bool service{};
    bool stdin_stop{};
};

ServiceOptions service_options;
std::stop_source shutdown_source;
std::mutex service_mutex;
SERVICE_STATUS_HANDLE service_handle{};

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
    SetServiceStatus(service_handle, &status);
}

void check_schema(database::Options options) {
    options.deadline = std::chrono::steady_clock::now() + std::chrono::seconds(options.timeout);
    database::Connection check(options);
    const auto native = database::inspect_migrations(check);
    if (native.dirty || native.pending || native.current_version != database::migration_catalog().size()) {
        throw std::runtime_error("Account service requires current native database migrations");
    }
    const auto version = std::to_string(webadmin_schema_version);
    if (check.scalar("SELECT COUNT(*) FROM dc24h_webadmin_schema_migrations") != version ||
        check.scalar("SELECT COUNT(*) FROM dc24h_webadmin_schema_migrations WHERE version BETWEEN 1 AND ?", {version}) != version) {
        throw std::runtime_error("Account service requires current WebAdmin database migrations");
    }
}

void serve() {
    WSADATA data{};
    if (WSAStartup(MAKEWORD(2, 2), &data)) { throw std::runtime_error("Cannot initialize Winsock"); }
    struct Winsock { ~Winsock() { WSACleanup(); } } winsock;

    auto authority = current_sid();
    if (service_options.service) { authority = private_pipe::virtual_service_sid(authority); }
    if (authority == service_options.peer) { throw std::runtime_error("Configure a distinct WebAdmin service identity"); }
    auto settings = [] {
        const auto pinned = open_local(wide(service_options.config), false, false);
        check_private_service_file_acl(pinned->get());
        return configuration::load_file(service_options.config);
    }();
    configuration::validate(settings);
    if (!settings.database.enabled || !settings.api.enabled || settings.authentication.enabled) {
        throw std::runtime_error("Account service requires database and API enabled with ADC authentication disabled");
    }
    const auto stop = shutdown_source.get_token();
    settings.database.shutdown = stop;
    check_schema(settings.database);
    if (stop.stop_requested()) { return; }
    auto handler = api::stage4_account_handler(std::move(settings.database), settings.network.roles);
    auto worker = start_stage4_api(settings.api.token_file, {std::move(authority), service_options.peer}, std::move(handler));
    if (service_options.service) {
        std::lock_guard lock(service_mutex);
        if (!stop.stop_requested()) { report(SERVICE_RUNNING); }
    } else if (!stop.stop_requested()) {
        std::cout << "dc24h-account-admin " << version << " ready" << std::endl;
    }
    std::mutex wait_mutex;
    std::unique_lock lock(wait_mutex);
    std::condition_variable_any wake;
    wake.wait(lock, stop, [] { return false; });
}

DWORD WINAPI service_control(DWORD code, DWORD, void*, void*) {
    if (code == SERVICE_CONTROL_INTERROGATE) { return NO_ERROR; }
    if (code != SERVICE_CONTROL_STOP && code != SERVICE_CONTROL_SHUTDOWN) { return ERROR_CALL_NOT_IMPLEMENTED; }
    std::lock_guard lock(service_mutex);
    report(SERVICE_STOP_PENDING);
    shutdown_source.request_stop();
    return NO_ERROR;
}

void WINAPI service_main(DWORD, wchar_t**) {
    {
        std::lock_guard lock(service_mutex);
        service_handle = RegisterServiceCtrlHandlerExW(service_name, service_control, nullptr);
        if (!service_handle) { return; }
        report(SERVICE_START_PENDING);
    }
    DWORD result = NO_ERROR;
    try { serve(); }
    catch (...) { if (!shutdown_source.stop_requested()) { result = ERROR_EXCEPTION_IN_SERVICE; } }
    std::lock_guard lock(service_mutex);
    report(SERVICE_STOPPED, result);
}

BOOL WINAPI console_control(DWORD code) {
    if (code != CTRL_C_EVENT && code != CTRL_BREAK_EVENT && code != CTRL_CLOSE_EVENT) { return FALSE; }
    shutdown_source.request_stop();
    return TRUE;
}

void stop_on_stdin(std::stop_token stop) {
    while (!stop.stop_requested()) {
        DWORD available{};
        if (!PeekNamedPipe(GetStdHandle(STD_INPUT_HANDLE), nullptr, 0, nullptr, &available, nullptr) || available) {
            shutdown_source.request_stop();
            return;
        }
        Sleep(25);
    }
}

void write_binary(std::string_view contents) {
    if (_setmode(_fileno(stdout), _O_BINARY) == -1 ||
        std::fwrite(contents.data(), 1, contents.size(), stdout) != contents.size() || std::fflush(stdout) != 0) {
        throw std::runtime_error("Cannot write private command output");
    }
}

void request(std::wstring_view token_path, std::wstring_view authority) {
    auto caller = current_sid();
    auto principals = authority.empty() ? PipeTokenPrincipals{std::move(caller), {}} :
        PipeTokenPrincipals{private_pipe::virtual_service_sid(authority), private_pipe::virtual_service_sid(caller)};
    if (principals.authority == principals.gateway) { throw std::runtime_error("Invalid WebAdmin service identity"); }
    if (_setmode(_fileno(stdin), _O_BINARY) == -1) { throw std::runtime_error("Cannot read private command input"); }
    std::string wire(api::max_request_bytes + 1, '\0');
    private_pipe::Erase erase_wire{wire};
    const auto bytes = std::fread(wire.data(), 1, wire.size(), stdin);
    if (std::ferror(stdin) || !bytes || bytes > api::max_request_bytes || !std::feof(stdin)) {
        throw std::runtime_error("Invalid private command input");
    }
    auto response = stage4_api_request(utf8(token_path), principals, std::string_view(wire).substr(0, bytes));
    private_pipe::Erase erase_response{response};
    write_binary(response);
}

int usage() {
    std::cerr << "Usage: dc24h-account-admin.exe --config FILE --stage4-serving [--service --peer-sid SID | --stop-on-stdin]\n"
                 "       dc24h-account-admin.exe --request TOKEN_FILE [--authority-sid SID]\n"
                 "       dc24h-account-admin.exe --read-gateway-config FILE | --version\n";
    return 2;
}

int entry(int argc, wchar_t** argv) {
    if (argc < 2) { return usage(); }
    const std::wstring_view command = argv[1];
    if (command == L"--version" && argc == 2) {
        std::cout << "dc24h-account-admin " << version << '\n';
        return 0;
    }
    if (command == L"--request" && (argc == 3 || (argc == 5 && std::wstring_view(argv[3]) == L"--authority-sid" && *argv[4]))) {
        request(argv[2], argc == 5 ? std::wstring_view(argv[4]) : std::wstring_view{});
        return 0;
    }
    if (command == L"--read-gateway-config" && argc == 3) {
        auto contents = read_gateway_runtime_file(utf8(argv[2]));
        private_pipe::Erase erase_contents{contents};
        write_binary(contents);
        return 0;
    }
    if (argc < 4 || command != L"--config" || std::wstring_view(argv[3]) != L"--stage4-serving") { return usage(); }
    service_options.config = utf8(argv[2]);
    for (int i = 4; i < argc; ++i) {
        const std::wstring_view flag = argv[i];
        if (flag == L"--service" && !service_options.service) { service_options.service = true; }
        else if (flag == L"--stop-on-stdin" && !service_options.stdin_stop) { service_options.stdin_stop = true; }
        else if (flag == L"--peer-sid" && service_options.peer.empty() && i + 1 < argc) {
            service_options.peer = private_pipe::virtual_service_sid(argv[++i]);
        } else { return usage(); }
    }
    if (service_options.service) {
        if (service_options.peer.empty() || service_options.stdin_stop) { return usage(); }
        SERVICE_TABLE_ENTRYW table[]{{const_cast<wchar_t*>(service_name), service_main}, {nullptr, nullptr}};
        return StartServiceCtrlDispatcherW(table) ? 0 : 1;
    }
    if (!SetConsoleCtrlHandler(console_control, TRUE)) { throw std::runtime_error("Cannot install console stop handler"); }
    std::jthread watcher;
    if (service_options.stdin_stop) { watcher = std::jthread(stop_on_stdin); }
    serve();
    return 0;
}
} // namespace
} // namespace dc24h::windows

int wmain(int argc, wchar_t** argv) {
    try { return dc24h::windows::entry(argc, argv); }
    catch (const std::exception&) {
        std::cerr << "Private account service command failed\n";
        return 1;
    }
}
