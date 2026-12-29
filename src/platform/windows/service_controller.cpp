#include "dc24h/platform/windows.hpp"
#include "dc24h/version.hpp"

#include <algorithm>
#include <chrono>
#include <iostream>
#include <optional>
#include <type_traits>

namespace {
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

constexpr wchar_t service_name[] = L"dc24h";

struct CloseService {
    void operator()(SC_HANDLE handle) const noexcept { CloseServiceHandle(handle); }
};
using ServiceHandle = std::unique_ptr<std::remove_pointer_t<SC_HANDLE>, CloseService>;

std::optional<SERVICE_STATUS_PROCESS> query(SC_HANDLE service) {
    SERVICE_STATUS_PROCESS status{};
    DWORD needed{};
    if (!QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, reinterpret_cast<BYTE*>(&status), sizeof status, &needed)) {
        return std::nullopt;
    }
    return status;
}

struct State {
    std::string_view active;
    std::string_view sub;
};

std::optional<State> describe(const SERVICE_STATUS_PROCESS& status) {
    switch (status.dwCurrentState) {
    case SERVICE_STOPPED:
        return status.dwWin32ExitCode == NO_ERROR ? State{"inactive", "dead"} : State{"failed", "failed"};
    case SERVICE_START_PENDING: return State{"activating", "start-pending"};
    case SERVICE_STOP_PENDING: return State{"deactivating", "stop-pending"};
    case SERVICE_RUNNING: return State{"active", "running"};
    case SERVICE_CONTINUE_PENDING: return State{"activating", "continue-pending"};
    case SERVICE_PAUSE_PENDING: return State{"pausing", "pause-pending"};
    case SERVICE_PAUSED: return State{"paused", "paused"};
    default: return std::nullopt;
    }
}

int refuse(std::string_view operation, std::string_view reason) {
    if (operation == "status") { std::cout << R"({"schema":1,"available":false,)"; }
    else { std::cout << R"({"operation":")" << operation << R"(",)"; }
    std::cout << R"("error":")" << reason << "\"}\n";
    return 1;
}

int show(const SERVICE_STATUS_PROCESS& status) {
    const auto state = describe(status);
    if (!state) { return refuse("status", "invalid_scm_response"); }
    const auto result = status.dwCurrentState == SERVICE_STOPPED && status.dwWin32ExitCode != NO_ERROR
        ? "exit-code" : "success";
    std::cout << R"({"schema":1,"available":true,"unit":"dc24h","load_state":"loaded","active_state":")"
              << state->active << R"(","sub_state":")" << state->sub << R"(","result":")" << result << "\"}\n";
    return 0;
}

DWORD remaining(Clock::time_point deadline) {
    const auto now = Clock::now();
    if (now >= deadline) { return 0; }
    return static_cast<DWORD>(std::chrono::ceil<std::chrono::milliseconds>(deadline - now).count());
}

bool wait_state(SC_HANDLE service, DWORD expected, DWORD pending, Clock::time_point deadline) {
    while (remaining(deadline)) {
        const auto status = query(service);
        if (!status || !remaining(deadline)) { break; }
        if (status->dwCurrentState == expected) { return true; }
        // Stop may have been accepted just before the service reports StopPending.
        if (status->dwCurrentState != pending &&
            !(expected == SERVICE_STOPPED && status->dwCurrentState == SERVICE_RUNNING)) { break; }
        Sleep(std::min<DWORD>(100, remaining(deadline)));
    }
    return false;
}

std::string_view action_error(DWORD error) {
    switch (error) {
    case ERROR_ACCESS_DENIED: return "unauthorized";
    case ERROR_SERVICE_ALREADY_RUNNING: return "already_active";
    case ERROR_SERVICE_NOT_ACTIVE: return "already_inactive";
    case ERROR_SERVICE_CANNOT_ACCEPT_CTRL: return "busy";
    case ERROR_SERVICE_DISABLED:
    case ERROR_DEPENDENT_SERVICES_RUNNING: return "action_failed";
    default: return "outcome_unknown";
    }
}

int change(SC_HANDLE service, const SERVICE_STATUS_PROCESS& before, std::string_view operation) {
    if (before.dwCurrentState != SERVICE_RUNNING && before.dwCurrentState != SERVICE_STOPPED) {
        return refuse(operation, "busy");
    }
    const bool running = before.dwCurrentState == SERVICE_RUNNING;
    if (operation == "start" && running) { return refuse(operation, "already_active"); }
    if (operation != "start" && !running) { return refuse(operation, "already_inactive"); }
    if ((before.dwServiceType & (SERVICE_WIN32_OWN_PROCESS | SERVICE_WIN32_SHARE_PROCESS)) != SERVICE_WIN32_OWN_PROCESS) {
        return refuse(operation, "unsupported_service_type");
    }

    const auto deadline = Clock::now() + 30s;
    if (operation != "start") {
        // Pin the Running service's process before requesting the stop, so
        // the wait targets that process even if a PID is later reused.
        if (!before.dwProcessId) { return refuse(operation, "invalid_scm_response"); }
        const dc24h::windows::Handle process(OpenProcess(SYNCHRONIZE, FALSE, before.dwProcessId));
        if (!process) { return refuse(operation, "process_unavailable"); }
        const auto confirmed = query(service);
        if (!confirmed || confirmed->dwCurrentState != SERVICE_RUNNING || confirmed->dwProcessId != before.dwProcessId ||
            !(confirmed->dwControlsAccepted & SERVICE_ACCEPT_STOP) ||
            WaitForSingleObject(process.get(), 0) != WAIT_TIMEOUT || !remaining(deadline)) {
            return refuse(operation, "busy");
        }
        SERVICE_STATUS ignored{};
        if (!ControlService(service, SERVICE_CONTROL_STOP, &ignored)) {
            return refuse(operation, action_error(GetLastError()));
        }
        if (!wait_state(service, SERVICE_STOPPED, SERVICE_STOP_PENDING, deadline) ||
            WaitForSingleObject(process.get(), remaining(deadline)) != WAIT_OBJECT_0) {
            return refuse(operation, "outcome_unknown");
        }
        const auto stopped = query(service);
        if (!stopped || stopped->dwCurrentState != SERVICE_STOPPED || stopped->dwWin32ExitCode != NO_ERROR) {
            return refuse(operation, "outcome_unknown");
        }
    }
    if (operation != "stop") {
        if (!remaining(deadline)) { return refuse(operation, "outcome_unknown"); }
        if (!StartServiceW(service, 0, nullptr)) {
            const auto error = GetLastError();
            return refuse(operation, operation == "restart" ? "outcome_unknown" : action_error(error));
        }
        if (!wait_state(service, SERVICE_RUNNING, SERVICE_START_PENDING, deadline)) {
            return refuse(operation, "outcome_unknown");
        }
    }
    std::cout << R"({"operation":")" << operation << R"(","outcome":"succeeded","active_state":")"
              << (operation == "stop" ? "inactive" : "active") << "\"}\n";
    return 0;
}
} // namespace

int main(int argc, char** argv) {
    const std::string_view operation = argc == 2 ? argv[1] : "";
    if (operation == "--version") {
        std::cout << "dc24h-service-controller " << dc24h::version << '\n';
        return 0;
    }
    DWORD access = SERVICE_QUERY_STATUS;
    if (operation == "start") { access |= SERVICE_START; }
    else if (operation == "stop") { access |= SERVICE_STOP; }
    else if (operation == "restart") { access |= SERVICE_START | SERVICE_STOP; }
    else if (operation != "status") {
        std::cerr << "Usage: dc24h-service-controller.exe status|start|stop|restart|--version\n";
        return 2;
    }
    const ServiceHandle manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!manager) { return refuse(operation, "scm_unavailable"); }
    const ServiceHandle service(OpenServiceW(manager.get(), service_name, access));
    if (!service) {
        switch (GetLastError()) {
        case ERROR_ACCESS_DENIED: return refuse(operation, "unauthorized");
        case ERROR_SERVICE_DOES_NOT_EXIST: return refuse(operation, "service_not_installed");
        default: return refuse(operation, "scm_unavailable");
        }
    }
    const auto status = query(service.get());
    if (!status) { return refuse(operation, "scm_unavailable"); }
    return operation == "status" ? show(*status) : change(service.get(), *status, operation);
}
