#include "stage4_maintenance.hpp"
#include "private_pipe.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <filesystem>

namespace dc24h::windows::maintenance {
namespace {
using nlohmann::json;
constexpr DWORD output_limit = 64U << 10;

struct Pipe {
    Handle read, write;
    Pipe() {
        SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
        HANDLE reader{}, writer{};
        if (!CreatePipe(&reader, &writer, &attributes, output_limit)) { private_pipe::fail(); }
        read.reset(reader);
        write.reset(writer);
    }
};

class ChildHandles {
public:
    explicit ChildHandles(std::array<HANDLE, 2>& handles) {
        SIZE_T size{};
        InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
        if (!size) { private_pipe::fail(); }
        const auto allocated = HeapAlloc(GetProcessHeap(), 0, size);
        if (!allocated) { private_pipe::fail(); }
        list_ = static_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(allocated);
        if (!InitializeProcThreadAttributeList(list_, 1, 0, &size)) {
            HeapFree(GetProcessHeap(), 0, list_);
            private_pipe::fail();
        }
        if (!UpdateProcThreadAttribute(list_, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handles.data(), sizeof(handles), nullptr, nullptr)) {
            release();
            private_pipe::fail();
        }
    }
    ~ChildHandles() { release(); }
    const auto& get() const { return list_; }

private:
    void release() {
        DeleteProcThreadAttributeList(list_);
        HeapFree(GetProcessHeap(), 0, list_);
    }
    LPPROC_THREAD_ATTRIBUTE_LIST list_{};
};

std::string run(std::string input, std::stop_token stop, bool local_operator) {
    private_pipe::Erase erase{input};
    const auto* files = _wgetenv(L"ProgramFiles");
    if (!files || !*files || stop.stop_requested() || input.size() > header_limit) { private_pipe::fail(); }
    const std::filesystem::path program(files);
    const auto pwsh = program / L"PowerShell" / L"7" / L"pwsh.exe";
    const auto directory = program / L"dc24h" / L"maintenance";
    const auto script = directory / L"stage4-host-maintenance.ps1";
    // The heap-backed handle list keeps every other inheritable handle out of the system child.
    Pipe in, out;
    if (!SetHandleInformation(in.write.get(), HANDLE_FLAG_INHERIT, 0) ||
        !SetHandleInformation(out.read.get(), HANDLE_FLAG_INHERIT, 0)) { private_pipe::fail(); }
    std::array handles{in.read.get(), out.write.get()};
    ChildHandles attributes(handles);
    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = in.read.get();
    startup.StartupInfo.hStdOutput = out.write.get();
    startup.StartupInfo.hStdError = out.write.get();
    startup.lpAttributeList = attributes.get();

    Handle job(CreateJobObjectW(nullptr, nullptr));
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!job || !SetInformationJobObject(job.get(), JobObjectExtendedLimitInformation, &limits, sizeof(limits))) {
        private_pipe::fail();
    }
    auto command = L"\"" + pwsh.native() + L"\" -NoLogo -NoProfile -NonInteractive -File \"" + script.native() + L"\"";
    if (local_operator) { command += L" -LocalOperator"; }
    PROCESS_INFORMATION process_info{};
    if (!CreateProcessW(pwsh.c_str(), command.data(), nullptr, nullptr, TRUE,
        EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW | CREATE_SUSPENDED, nullptr, directory.c_str(),
        &startup.StartupInfo, &process_info)) { private_pipe::fail(); }
    Handle process(process_info.hProcess), thread(process_info.hThread);
    if (!AssignProcessToJobObject(job.get(), process.get())) {
        TerminateProcess(process.get(), 1);
        private_pipe::fail();
    }
    if (ResumeThread(thread.get()) == static_cast<DWORD>(-1)) { private_pipe::fail(); }
    out.write.reset();
    in.read.reset();
    input.push_back('\n');
    DWORD written{};
    if (!WriteFile(in.write.get(), input.data(), static_cast<DWORD>(input.size()), &written, nullptr) ||
        written != input.size()) { private_pipe::fail(); }
    in.write.reset();

    std::string output;
    const auto deadline = GetTickCount64() + 120000;
    while (!stop.stop_requested() && GetTickCount64() < deadline) {
        DWORD available{};
        if (!PeekNamedPipe(out.read.get(), nullptr, 0, nullptr, &available, nullptr) &&
            GetLastError() != ERROR_BROKEN_PIPE) { private_pipe::fail(); }
        if (available) {
            std::array<char, 4096> bytes{};
            DWORD size{};
            if (!ReadFile(out.read.get(), bytes.data(), std::min<DWORD>(available, bytes.size()), &size, nullptr) ||
                !size || output.size() + size > output_limit) { private_pipe::fail(); }
            output.append(bytes.data(), size);
            continue;
        }
        const auto wait = WaitForSingleObject(process.get(), 25);
        if (wait == WAIT_OBJECT_0) {
            DWORD code{};
            if (!GetExitCodeProcess(process.get(), &code) || code != 0) { private_pipe::fail(); }
            // The process may have written its last bytes since the previous peek.
            if (PeekNamedPipe(out.read.get(), nullptr, 0, nullptr, &available, nullptr) && available) { continue; }
            return output;
        }
        if (wait != WAIT_TIMEOUT) { private_pipe::fail(); }
    }
    private_pipe::fail();
}
} // namespace

nlohmann::json host_operation(nlohmann::json request, std::stop_token stop, bool local_operator) {
    auto wire = run(request.dump(), stop, local_operator);
    private_pipe::Erase erase{wire};
    auto result = json::parse(wire, nullptr, false);
    if (!result.is_object() || result.size() != 2 || !result.contains("body") ||
        !result.contains("status") || !result["status"].is_number_unsigned()) { private_pipe::fail(); }
    const auto status = result["status"].get<unsigned>();
    if (status != 200 && (status < 400 || status > 599)) { private_pipe::fail(); }
    return result;
}
} // namespace dc24h::windows::maintenance
