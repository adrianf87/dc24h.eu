#include "dc24h/api/accounts.hpp"
#include "dc24h/api/http.hpp"
#include "dc24h/configuration/configuration.hpp"
#include "dc24h/platform/inet.hpp"
#include "dc24h/version.hpp"
#include "private_pipe.hpp"
#include "local_admin.hpp"
#include "stage4_live_routes.hpp"
#include "stage4_maintenance_audit.hpp"
#include "stage4_pipe.hpp"
#include "../../configuration/internal.hpp"

#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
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
    std::string config, live_token, remote_token, local_token;
    std::wstring peer;
    bool service{};
    bool stdin_stop{};
    bool local{};
    bool local_host{};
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

void check_schema(database::Options options, bool stage4) {
    options.deadline = std::chrono::steady_clock::now() + std::chrono::seconds(options.timeout);
    database::Connection check(options);
    const auto native = database::inspect_migrations(check);
    if (native.dirty || native.pending || native.current_version != database::migration_catalog().size()) {
        throw std::runtime_error("Account service requires current native database migrations");
    }
    if (!stage4) { return; }
    const auto version = std::to_string(webadmin_schema_version);
    if (check.scalar("SELECT COUNT(*) FROM dc24h_webadmin_schema_migrations") != version ||
        check.scalar("SELECT COUNT(*) FROM dc24h_webadmin_schema_migrations WHERE version BETWEEN 1 AND ?", {version}) != version) {
        throw std::runtime_error("Account service requires current WebAdmin database migrations");
    }
}

api::AccountHandler with_live_control(api::AccountHandler handler, std::string token, PipeTokenPrincipals principals) {
    return [handler = std::move(handler), token = std::move(token), principals = std::move(principals)]
        (const api::Request& request) mutable {
        if (!stage4_live_route(request.target)) { return handler(request); }
        if (token.empty()) { return api::response(404, R"({"error":"not_found"})"); }
        std::string wire = "POST " + request.target + " HTTP/1.1\r\nHost: localhost\r\n"
            "Content-Type: application/x-www-form-urlencoded\r\nConnection: close\r\nContent-Length: " +
            std::to_string(request.body.size()) + "\r\n\r\n";
        private_pipe::Erase scrub{wire};
        wire += request.body;
        try { return stage4_live_api_request(token, principals, wire); }
        catch (const std::exception&) { return api::response(503, R"({"error":"outcome_unknown"})"); }
    };
}

void serve() {
    WSADATA data{};
    if (WSAStartup(MAKEWORD(2, 2), &data)) { throw std::runtime_error("Cannot initialize Winsock"); }
    struct Winsock { ~Winsock() { WSACleanup(); } } winsock;

    auto authority = current_sid();
    if (service_options.service && authority != private_pipe::lookup_service_sid(L"NT SERVICE\\dc24h-stage4")) {
        throw std::runtime_error("Run the account service under its configured Windows identity");
    }
    if (authority == service_options.peer) { throw std::runtime_error("Configure a distinct WebAdmin service identity"); }
    auto settings = [] {
        const auto pinned = open_local(wide(service_options.config), false, false);
        check_private_service_file_acl(pinned->get());
        return configuration::load_file(service_options.config);
    }();
    configuration::validate(settings);
    if (!settings.database.enabled || (!service_options.local && !settings.api.enabled) || settings.authentication.enabled) {
        throw std::runtime_error("Account service requires SQL with ADC authentication disabled");
    }
    configuration::detail::reject_alias(service_options.live_token, {settings.api.token_file, service_options.remote_token,
        settings.database.password_file, service_options.config}, "The live control token requires a separate private file");
    configuration::detail::reject_alias(service_options.remote_token, {settings.api.token_file, settings.database.password_file,
        service_options.config}, "The Remote WebAdmin token requires a separate private file");
    const auto stop = shutdown_source.get_token();
    settings.database.shutdown = stop;
    check_schema(settings.database, !service_options.local);
    if (stop.stop_requested()) { return; }
    if (service_options.local) {
        configuration::detail::reject_alias(service_options.local_token, {settings.api.token_file,
            settings.database.password_file, service_options.config}, "Local WebAdmin requires a separate private token");
        auto host = local_host_administration(settings.database, stop);
        auto worker = start_local_api(service_options.local_token, authority,
            api::account_handler(std::move(settings.database), settings.network.roles, std::move(host)));
        std::cout << "dc24h-account-admin " << version << " local WebAdmin ready" << std::endl;
        std::mutex mutex;
        std::unique_lock lock(mutex);
        std::condition_variable_any wake;
        wake.wait(lock, stop, [] { return false; });
        return;
    }
    PipeTokenPrincipals live{authority, {}};
    if (!service_options.live_token.empty() && service_options.service) {
        live = {private_pipe::lookup_service_sid(L"NT SERVICE\\dc24h"), authority};
    }
    auto handler = api::stage4_account_handler(settings.database, settings.network.roles);
    auto worker = start_stage4_api(settings.api.token_file, {authority, service_options.peer},
        with_live_control(std::move(handler), service_options.live_token, std::move(live)));
    std::jthread maintenance_audit;
    if (service_options.service) {
        const auto* program_data = _wgetenv(L"ProgramData");
        if (!program_data || !*program_data) { throw std::runtime_error("Missing Windows ProgramData"); }
        const auto audit_token = std::filesystem::path(program_data) / L"dc24h-stage4-shared" / L"maintenance-audit.token";
        if (std::filesystem::exists(audit_token)) {
            maintenance_audit = start_stage4_maintenance_audit_api(utf8(audit_token.native()), {L"S-1-5-18", authority},
                maintenance::audit_handler(settings.database));
        }
    }
    std::jthread host;
    if (!service_options.live_token.empty()) {
        const auto hub = service_options.service ? private_pipe::lookup_service_sid(L"NT SERVICE\\dc24h") : std::wstring{};
        host = start_stage4_host_api(service_options.live_token, {authority, hub},
            api::stage4_adc_owner_host_handler(settings.database));
    }
    std::jthread remote;
    if (!service_options.remote_token.empty()) {
        const auto peer = service_options.service ? private_pipe::lookup_service_sid(L"NT SERVICE\\dc24h-remote") : std::wstring{};
        remote = start_stage4_remote_api(service_options.remote_token, {authority, peer},
            api::public_account_access_handler(std::move(settings.database), settings.network.roles));
    }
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

void request(std::wstring_view token_path, std::wstring_view authority, std::wstring_view command) {
    auto caller = current_sid();
    auto principals = authority.empty() ? PipeTokenPrincipals{std::move(caller), {}} :
        PipeTokenPrincipals{private_pipe::virtual_service_sid(authority), private_pipe::virtual_service_sid(caller)};
    if (principals.authority == principals.gateway) { throw std::runtime_error("Invalid WebAdmin service identity"); }
    if (_setmode(_fileno(stdin), _O_BINARY) == -1) { throw std::runtime_error("Cannot read private command input"); }
    const auto request_limit = command == L"--request" ? api::max_request_bytes : api::max_header_bytes;
    std::string wire(request_limit + 1, '\0');
    private_pipe::Erase erase_wire{wire};
    const auto bytes = std::fread(wire.data(), 1, wire.size(), stdin);
    if (std::ferror(stdin) || !bytes || bytes > request_limit || !std::feof(stdin)) {
        throw std::runtime_error("Invalid private command input");
    }
    const auto body = std::string_view(wire).substr(0, bytes);
    auto response = command == L"--local-request" ? local_api_request(utf8(token_path), principals.authority, body) :
        command == L"--remote-request" ? stage4_remote_api_request(utf8(token_path), principals, body) :
        stage4_api_request(utf8(token_path), principals, body);
    private_pipe::Erase erase_response{response};
    write_binary(response);
}

int usage() {
    std::cerr << "Usage: dc24h-account-admin.exe --config FILE --stage4-serving [--service --peer-sid SID | --stop-on-stdin]\n"
                 "       [--live-token FILE] [--remote-token FILE]\n"
                 "       dc24h-account-admin.exe --request|--remote-request TOKEN_FILE [--authority-sid SID]\n"
                 "       dc24h-account-admin.exe --config FILE --local-serving --local-token FILE --enable-local-host [--stop-on-stdin]\n"
                 "       dc24h-account-admin.exe --local-request TOKEN_FILE\n"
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
    const bool stage4_request = command == L"--request" || command == L"--remote-request";
    if (((stage4_request || command == L"--local-request") && argc == 3) ||
        (stage4_request && argc == 5 && std::wstring_view(argv[3]) == L"--authority-sid" && *argv[4])) {
        request(argv[2], argc == 5 ? std::wstring_view(argv[4]) : std::wstring_view{}, command);
        return 0;
    }
    if (command == L"--read-gateway-config" && argc == 3) {
        auto contents = read_gateway_runtime_file(utf8(argv[2]));
        private_pipe::Erase erase_contents{contents};
        write_binary(contents);
        return 0;
    }
    if (argc < 4 || command != L"--config") { return usage(); }
    service_options.local = std::wstring_view(argv[3]) == L"--local-serving";
    if (!service_options.local && std::wstring_view(argv[3]) != L"--stage4-serving") { return usage(); }
    service_options.config = utf8(argv[2]);
    for (int i = 4; i < argc; ++i) {
        const std::wstring_view flag = argv[i];
        if (flag == L"--service" && !service_options.service) { service_options.service = true; }
        else if (flag == L"--stop-on-stdin" && !service_options.stdin_stop) { service_options.stdin_stop = true; }
        else if (flag == L"--local-token" && service_options.local && service_options.local_token.empty() && i + 1 < argc) {
            service_options.local_token = utf8(argv[++i]);
        } else if (flag == L"--enable-local-host" && service_options.local && !service_options.local_host) {
            service_options.local_host = true;
        } else if (flag == L"--peer-sid" && service_options.peer.empty() && i + 1 < argc) {
            service_options.peer = private_pipe::virtual_service_sid(argv[++i]);
        } else if (flag == L"--live-token" && service_options.live_token.empty() && i + 1 < argc) {
            service_options.live_token = utf8(argv[++i]);
        } else if (flag == L"--remote-token" && service_options.remote_token.empty() && i + 1 < argc) {
            service_options.remote_token = utf8(argv[++i]);
        } else { return usage(); }
    }
    if (service_options.local && (service_options.local_token.empty() || !service_options.local_host || service_options.service || !service_options.peer.empty() ||
        !service_options.live_token.empty() || !service_options.remote_token.empty())) { return usage(); }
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
