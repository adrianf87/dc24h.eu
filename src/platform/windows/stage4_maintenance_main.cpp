#include <winsock2.h>

#include "stage4_maintenance.hpp"
#include "private_pipe.hpp"

#include <cstdio>
#include <fcntl.h>
#include <io.h>
#include <mutex>

namespace dc24h::windows::maintenance {
namespace {
constexpr wchar_t service_name[] = L"dc24h-maintenance";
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

void ready() {
    std::lock_guard lock(service_mutex);
    if (!shutdown_source.stop_requested()) { report(SERVICE_RUNNING); }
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
    WSADATA data{};
    if (WSAStartup(MAKEWORD(2, 2), &data)) { result = ERROR_EXCEPTION_IN_SERVICE; }
    else {
        try { serve(shutdown_source.get_token(), ready); }
        catch (...) { if (!shutdown_source.stop_requested()) { result = ERROR_EXCEPTION_IN_SERVICE; } }
        WSACleanup();
    }
    std::lock_guard lock(service_mutex);
    report(SERVICE_STOPPED, result);
}

void print_response(std::wstring_view path) {
    if (_setmode(_fileno(stdin), _O_BINARY) == -1 || _setmode(_fileno(stdout), _O_BINARY) == -1) {
        private_pipe::fail();
    }
    std::string header;
    private_pipe::Erase erase{header};
    header.reserve(header_limit + 1);
    for (auto byte = std::fgetc(stdin); byte != '\n'; byte = std::fgetc(stdin)) {
        if (byte == EOF || header.size() == header_limit) { private_pipe::fail(); }
        header.push_back(static_cast<char>(byte));
    }
    const auto response = request(utf8(path), header);
    if (std::fwrite(response.data(), 1, response.size(), stdout) != response.size() || std::fflush(stdout) != 0) {
        private_pipe::fail();
    }
}
} // namespace
} // namespace dc24h::windows::maintenance

int wmain(int argc, wchar_t** argv) {
    using namespace dc24h::windows::maintenance;
    try {
        if (argc == 2 && std::wstring_view(argv[1]) == L"--service") {
            SERVICE_TABLE_ENTRYW table[]{{const_cast<wchar_t*>(service_name), service_main}, {nullptr, nullptr}};
            return StartServiceCtrlDispatcherW(table) ? 0 : 1;
        }
        if (argc == 3 && std::wstring_view(argv[1]) == L"--request" && *argv[2]) {
            print_response(argv[2]);
            return 0;
        }
    } catch (const std::exception&) {
        std::fputs("Windows maintenance service unavailable\n", stderr);
        return 1;
    }
    std::fputs("Usage: dc24h-maintenance.exe --service | --request TOKEN_FILE\n", stderr);
    return 2;
}
