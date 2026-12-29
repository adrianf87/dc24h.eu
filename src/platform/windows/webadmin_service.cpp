#include "dc24h/platform/windows.hpp"

#include <knownfolders.h>
#include <sddl.h>
#include <shlobj.h>
#include <array>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <vector>

namespace dc24h::windows {
namespace {
namespace fs = std::filesystem;
struct Profile {
    const wchar_t* name;
    const wchar_t* identity;
    const wchar_t* script;
    std::string_view ready;
};
constexpr Profile stage4{L"dc24h-webadmin", L"NT SERVICE\\dc24h-webadmin", L"windows-stage4.mjs", "stage4-ready\n"};
constexpr Profile remote{L"dc24h-remote", L"NT SERVICE\\dc24h-remote", L"windows-remote.mjs", "remote-ready\n"};
const Profile* selected = &stage4;
SERVICE_STATUS_HANDLE service_status{};
Handle stop_event;
fs::path selected_node, runtime_file;

[[noreturn]] void failure() { throw std::runtime_error("Windows WebAdmin service setup or startup failed"); }

void report(DWORD state, DWORD result = NO_ERROR, DWORD progress = 0) {
    SERVICE_STATUS status{};
    status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    status.dwCurrentState = state;
    status.dwControlsAccepted = state == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN : 0;
    status.dwWin32ExitCode = result;
    status.dwCheckPoint = progress;
    status.dwWaitHint = progress ? 8000 : 0;
    SetServiceStatus(service_status, &status);
}

bool matches(const fs::path& left, const fs::path& right) {
    return CompareStringOrdinal(left.c_str(), -1, right.c_str(), -1, TRUE) == CSTR_EQUAL;
}

std::wstring quoted(const fs::path& path) {
    const auto& text = path.native();
    if (!path.is_absolute() || text.empty() || text.find(L'"') != text.npos || text.back() == L'\\') { failure(); }
    return L'"' + text + L'"';
}

fs::path program_files() {
    PWSTR directory{};
    if (FAILED(SHGetKnownFolderPath(FOLDERID_ProgramFiles, KF_FLAG_DEFAULT, nullptr, &directory))) { failure(); }
    const std::unique_ptr<void, decltype(&CoTaskMemFree)> guard(directory, CoTaskMemFree);
    return directory;
}

void require_service_identity() {
    alignas(DWORD) std::array<BYTE, SECURITY_MAX_SID_SIZE> storage{};
    std::array<wchar_t, 256> domain{};
    DWORD size = static_cast<DWORD>(storage.size()), length = static_cast<DWORD>(domain.size());
    SID_NAME_USE use{};
    if (!LookupAccountNameW(nullptr, selected->identity, storage.data(), &size, domain.data(), &length, &use)) {
        failure();
    }
    PWSTR value{};
    if (!ConvertSidToStringSidW(storage.data(), &value)) { failure(); }
    const std::unique_ptr<void, decltype(&LocalFree)> guard(value, LocalFree);
    if (current_sid() != value) { failure(); }
}

std::wstring child_environment() {
    std::array<wchar_t, 32768> directory{};
    const auto length = GetWindowsDirectoryW(directory.data(), static_cast<UINT>(directory.size()));
    if (!length || length >= directory.size()) { failure(); }
    std::wstring result = L"SystemRoot=";
    result.append(directory.data(), length);
    result.push_back(L'\0');
    return result;
}

struct Child {
    Handle job, process, input, output;
};

Child launch() {
    require_service_identity();
    const auto programs = program_files();
    const auto bin = programs / L"dc24h" / L"bin";
    const auto node = programs / L"nodejs" / L"node.exe";
    const auto script = bin.parent_path() / L"webadmin" / selected->script;
    std::array<wchar_t, 32768> module{};
    const auto length = GetModuleFileNameW(nullptr, module.data(), static_cast<DWORD>(module.size()));
    if (!length || length >= module.size() || !matches(module.data(), bin / L"dc24h-webadmin-service.exe") ||
        !matches(selected_node, node)) { failure(); }
    // Keep every directory and the selected files pinned until CreateProcess
    // returns. The bundle and executable are installed under Program Files.
    const auto node_file = open_local(node, false, false);
    const auto script_file = open_local(script, false, false);
    const auto account_file = open_local(bin / L"dc24h-account-admin.exe", false, false);
    const auto remote_files = selected == &remote ? open_local(bin / L"dc24h-remote-files.node", false, false) : std::nullopt;

    SECURITY_ATTRIBUTES inheritable{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
    Child child;
    HANDLE read{}, write{};
    if (!CreatePipe(&read, &write, &inheritable, 4096)) { failure(); }
    Handle input(read);
    child.input.reset(write);
    if (!CreatePipe(&read, &write, &inheritable, 4096)) { failure(); }
    child.output.reset(read);
    Handle output(write);
    Handle diagnostics(CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &inheritable,
                                   OPEN_EXISTING, 0, nullptr));
    if (diagnostics.get() == INVALID_HANDLE_VALUE ||
        !SetHandleInformation(child.input.get(), HANDLE_FLAG_INHERIT, 0) ||
        !SetHandleInformation(child.output.get(), HANDLE_FLAG_INHERIT, 0)) { failure(); }

    SIZE_T size{};
    InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
    std::vector<std::byte> bytes(size);
    auto attributes = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(bytes.data());
    if (!size || !InitializeProcThreadAttributeList(attributes, 1, 0, &size)) { failure(); }
    const std::unique_ptr<std::remove_pointer_t<LPPROC_THREAD_ATTRIBUTE_LIST>, decltype(&DeleteProcThreadAttributeList)>
        guard(attributes, DeleteProcThreadAttributeList);
    std::array<HANDLE, 3> handles{input.get(), output.get(), diagnostics.get()};
    if (!UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                   handles.data(), sizeof(handles), nullptr, nullptr)) { failure(); }

    child.job.reset(CreateJobObjectW(nullptr, nullptr));
    if (!child.job) { failure(); }
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (selected == &remote) {
        limits.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_JOB_MEMORY | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        limits.BasicLimitInformation.ActiveProcessLimit = 32;
        limits.JobMemoryLimit = 512ULL * 1024 * 1024;
    }
    if (!SetInformationJobObject(child.job.get(), JobObjectExtendedLimitInformation, &limits, sizeof(limits))) { failure(); }

    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = input.get();
    startup.StartupInfo.hStdOutput = output.get();
    startup.StartupInfo.hStdError = diagnostics.get();
    startup.lpAttributeList = attributes;
    PROCESS_INFORMATION process{};
    const auto work = script.parent_path();
    auto command = quoted(node) + L" --use-system-ca " + quoted(script) + L" --scm-child " +
                   quoted(runtime_file) + L' ' + quoted(bin);
    auto environment = child_environment();
    if (!CreateProcessW(node.c_str(), command.data(), nullptr, nullptr, TRUE,
                        CREATE_NO_WINDOW | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
                        environment.data(), work.c_str(), &startup.StartupInfo, &process)) { failure(); }
    child.process.reset(process.hProcess);
    const Handle thread(process.hThread);
    if (!AssignProcessToJobObject(child.job.get(), child.process.get()) || ResumeThread(thread.get()) == DWORD(-1)) {
        TerminateProcess(child.process.get(), ERROR_EXCEPTION_IN_SERVICE);
        failure();
    }
    return child;
}

bool wait_ready(const Child& child) {
    const auto ready_message = selected->ready;
    std::string output;
    const auto start = GetTickCount64();
    DWORD progress = 1;
    while (GetTickCount64() - start < 60000) {
        const auto elapsed = GetTickCount64() - start;
        if (const auto next = static_cast<DWORD>(elapsed / 4000) + 1; next != progress) {
            progress = next;
            report(SERVICE_START_PENDING, NO_ERROR, progress);
        }
        DWORD available{};
        if (!PeekNamedPipe(child.output.get(), nullptr, 0, nullptr, &available, nullptr)) { return false; }
        if (available) {
            std::array<char, 32> buffer{};
            DWORD count{};
            if (available > ready_message.size() - output.size() ||
                !ReadFile(child.output.get(), buffer.data(), available, &count, nullptr)) { return false; }
            output.append(buffer.data(), count);
            if (!ready_message.starts_with(output)) { return false; }
            if (output == ready_message) { return WaitForSingleObject(child.process.get(), 0) == WAIT_TIMEOUT; }
        }
        const HANDLE pending[]{stop_event.get(), child.process.get()};
        if (WaitForMultipleObjects(2, pending, FALSE, 50) != WAIT_TIMEOUT) { return false; }
    }
    return false;
}

DWORD WINAPI control(DWORD code, DWORD, void*, void*) {
    if (code == SERVICE_CONTROL_INTERROGATE) { return NO_ERROR; }
    if (code != SERVICE_CONTROL_STOP && code != SERVICE_CONTROL_SHUTDOWN) { return ERROR_CALL_NOT_IMPLEMENTED; }
    return SetEvent(stop_event.get()) ? NO_ERROR : GetLastError();
}

void WINAPI service_main(DWORD, wchar_t**) {
    stop_event.reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    service_status = RegisterServiceCtrlHandlerExW(selected->name, control, nullptr);
    if (!service_status) { return; }
    report(SERVICE_START_PENDING, NO_ERROR, 1);
    DWORD result = ERROR_EXCEPTION_IN_SERVICE;
    try {
        if (!stop_event) { failure(); }
        auto child = launch();
        if (wait_ready(child)) {
            report(SERVICE_RUNNING);
            const HANDLE pending[]{stop_event.get(), child.process.get()};
            if (WaitForMultipleObjects(2, pending, FALSE, INFINITE) == WAIT_OBJECT_0) {
                report(SERVICE_STOP_PENDING, NO_ERROR, 1);
                child.input.reset();
                if (WaitForSingleObject(child.process.get(), 5000) == WAIT_OBJECT_0) { result = NO_ERROR; }
                else {
                    TerminateJobObject(child.job.get(), ERROR_TIMEOUT);
                    WaitForSingleObject(child.process.get(), 1000);
                    result = ERROR_TIMEOUT;
                }
            }
        }
    } catch (const std::exception&) {}
    report(SERVICE_STOPPED, result);
}
} // namespace
} // namespace dc24h::windows

int wmain(int argc, wchar_t** argv) {
    using namespace dc24h::windows;
    if (argc != 4) { return 2; }
    const std::wstring_view mode(argv[1]);
    if (mode == L"--remote-service") { selected = &remote; }
    else if (mode != L"--service") { return 2; }
    selected_node = argv[2];
    runtime_file = argv[3];
    SERVICE_TABLE_ENTRYW table[]{{const_cast<wchar_t*>(selected->name), service_main}, {nullptr, nullptr}};
    return StartServiceCtrlDispatcherW(table) ? 0 : 1;
}
