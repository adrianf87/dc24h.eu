#pragma once

#include "dc24h/platform/windows.hpp"

#include <optional>
#include <string_view>
#include <type_traits>

namespace dc24h::windows::scm {

inline constexpr wchar_t hub_service_name[] = L"dc24h";

struct CloseService {
    void operator()(SC_HANDLE handle) const noexcept { CloseServiceHandle(handle); }
};
using ServiceHandle = std::unique_ptr<std::remove_pointer_t<SC_HANDLE>, CloseService>;

inline std::optional<SERVICE_STATUS_PROCESS> query(SC_HANDLE service) {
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

inline std::optional<State> describe(const SERVICE_STATUS_PROCESS& status) {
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

inline std::string_view result(const SERVICE_STATUS_PROCESS& status) noexcept {
    return status.dwCurrentState == SERVICE_STOPPED && status.dwWin32ExitCode != NO_ERROR ? "exit-code" : "success";
}

} // namespace dc24h::windows::scm
