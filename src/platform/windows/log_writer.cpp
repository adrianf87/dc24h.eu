#include "../../logging/log_writer.hpp"
#include "dc24h/logging/logger.hpp"
#include "dc24h/platform/windows.hpp"
#include "dc24h/text/configuration_text.hpp"

#include <sddl.h>
#include <process.h>

#include <algorithm>
#include <condition_variable>
#include <cstring>
#include <mutex>
#include <stdexcept>
#include <utility>

namespace dc24h::logging {
namespace {
using namespace std::chrono_literals;
using windows::Handle;
namespace fs = std::filesystem;

constexpr std::int64_t file_limit = 16 * 1024 * 1024;
constexpr auto record_budget = 250ms;
std::atomic<unsigned> active_workers{};

[[noreturn]] void refuse() { throw std::runtime_error("Cannot open trusted Windows log destination"); }

bool missing(DWORD error) noexcept { return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND; }

bool same_file(const BY_HANDLE_FILE_INFORMATION& a, const BY_HANDLE_FILE_INFORMATION& b) noexcept {
    return a.dwVolumeSerialNumber == b.dwVolumeSerialNumber && a.nFileIndexHigh == b.nFileIndexHigh &&
        a.nFileIndexLow == b.nFileIndexLow;
}

bool regular_file(HANDLE file, BY_HANDLE_FILE_INFORMATION& status) noexcept {
    return file != INVALID_HANDLE_VALUE && GetFileType(file) == FILE_TYPE_DISK &&
        GetFileInformationByHandle(file, &status) && status.nNumberOfLinks == 1 &&
        !(status.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT));
}

Handle duplicate_stderr() noexcept {
    const auto source = GetStdHandle(STD_ERROR_HANDLE);
    HANDLE duplicate{};
    const auto process = GetCurrentProcess();
    if (!source || source == INVALID_HANDLE_VALUE ||
        !DuplicateHandle(process, source, process, &duplicate, 0, FALSE, DUPLICATE_SAME_ACCESS)) { return {}; }
    return Handle(duplicate);
}

RecordResult write_record(HANDLE file, std::string_view record) noexcept {
    DWORD written{};
    const auto length = static_cast<DWORD>(record.size());
    if (WriteFile(file, record.data(), length, &written, nullptr) && written == length) {
        return RecordResult::complete;
    }
    if (written) { return RecordResult::partial; }
    const auto error = GetLastError();
    return error == ERROR_BROKEN_PIPE || error == ERROR_NO_DATA ? RecordResult::disconnected : RecordResult::unwritten;
}

class LogFile {
public:
    LogFile(const std::string& path, const std::vector<std::string>& protected_paths, bool json)
        : name_(checked_path(path)), backup_(name_.wstring() + L".1"), directory_(windows::open_local(name_.parent_path(), true, true)),
          json_(json) {
        wchar_t filesystem[16]{};
        if (!GetVolumeInformationW(name_.root_path().c_str(), nullptr, 0, nullptr, nullptr, nullptr, filesystem,
                                   static_cast<DWORD>(std::size(filesystem))) || std::wstring_view(filesystem) != L"NTFS") { refuse(); }
        protected_.reserve(protected_paths.size());
        for (const auto& value : protected_paths) {
            if (value.empty()) { continue; }
            const auto candidate = fs::absolute(windows::wide(value)).lexically_normal();
            if (same_name(name_, candidate) || same_name(backup_, candidate)) {
                throw std::invalid_argument("Log file cannot target configuration or credential files");
            }
            if (auto existing = identity_at(candidate)) { protected_.push_back(*existing); }
        }
        verify_backup();
        file_ = open(OPEN_ALWAYS);
        check_last_line();
    }

    RecordResult append(std::string_view record) {
        if (rotated_) {
            // The old handle still pins the backup during a retry after ENOSPC.
            file_ = open(CREATE_NEW);
            rotated_ = false;
            needs_newline_ = false;
        }
        BY_HANDLE_FILE_INFORMATION status{};
        check(file_.get(), status);
        LARGE_INTEGER size{};
        if (!GetFileSizeEx(file_.get(), &size)) { return RecordResult::unwritten; }
        const auto bytes = static_cast<std::int64_t>(record.size()) + (needs_newline_ ? 1 : 0);
        if (size.QuadPart > file_limit - bytes) {
            rotate();
            file_ = open(CREATE_NEW);
            rotated_ = false;
            needs_newline_ = false;
        }
        LARGE_INTEGER zero{};
        if (!SetFilePointerEx(file_.get(), zero, nullptr, FILE_END)) { return RecordResult::unwritten; }
        if (needs_newline_ && write_record(file_.get(), "\n") != RecordResult::complete) { return RecordResult::unwritten; }
        const auto result = write_record(file_.get(), record);
        needs_newline_ = result == RecordResult::partial;
        return result;
    }

private:
    static fs::path checked_path(std::string_view value) {
        if (!text::valid_configuration_text(value, text::ConfigurationText::path)) { refuse(); }
        auto result = fs::absolute(windows::wide(value)).lexically_normal();
        const auto leaf = result.filename().native();
        if (result.root_name().native().size() != 2 || GetDriveTypeW(result.root_path().c_str()) != DRIVE_FIXED ||
            leaf.empty() || leaf.find_first_of(L":*?\"<>|") != leaf.npos || leaf.ends_with(L' ') || leaf.ends_with(L'.')) { refuse(); }
        return result;
    }

    static bool same_name(const fs::path& a, const fs::path& b) noexcept {
        return CompareStringOrdinal(a.c_str(), -1, b.c_str(), -1, TRUE) == CSTR_EQUAL;
    }

    static std::optional<BY_HANDLE_FILE_INFORMATION> identity_at(const fs::path& path) {
        Handle file(CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr));
        if (file.get() == INVALID_HANDLE_VALUE) {
            if (missing(GetLastError())) { return {}; }
            refuse();
        }
        BY_HANDLE_FILE_INFORMATION status{};
        if (!GetFileInformationByHandle(file.get(), &status)) { refuse(); }
        return status;
    }

    void check(HANDLE file, BY_HANDLE_FILE_INFORMATION& status) const {
        if (!regular_file(file, status) || std::ranges::any_of(protected_, [&](const auto& id) { return same_file(id, status); })) {
            refuse();
        }
        windows::check_acl(file);
    }

    void verify_backup() const {
        auto backup = windows::open_local(backup_, false, true, true);
        if (backup) {
            BY_HANDLE_FILE_INFORMATION status{};
            check(backup->get(), status);
        }
    }

    Handle open(DWORD disposition) const {
        const auto acl = L"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + windows::current_sid() + L")";
        PSECURITY_DESCRIPTOR descriptor{};
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(acl.c_str(), SDDL_REVISION_1, &descriptor, nullptr)) { refuse(); }
        const std::unique_ptr<void, decltype(&LocalFree)> cleanup(descriptor, LocalFree);
        SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), descriptor, FALSE};
        Handle file(CreateFileW(name_.c_str(), GENERIC_READ | GENERIC_WRITE | DELETE, FILE_SHARE_READ, &attributes,
            disposition, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        BY_HANDLE_FILE_INFORMATION status{};
        check(file.get(), status);
        return file;
    }

    void check_last_line() {
        LARGE_INTEGER size{};
        if (!GetFileSizeEx(file_.get(), &size)) { refuse(); }
        if (size.QuadPart == 0) { return; }
        LARGE_INTEGER last{};
        last.QuadPart = -1;
        DWORD read{};
        char byte{};
        if (!SetFilePointerEx(file_.get(), last, nullptr, FILE_END) || !ReadFile(file_.get(), &byte, 1, &read, nullptr) || read != 1) { refuse(); }
        if (byte != '\n' && json_) { throw std::runtime_error("Connection log ends in an incomplete record"); }
        needs_newline_ = byte != '\n';
    }

    void rotate() {
        windows::check_acl(directory_->get());
        verify_backup();
        const auto& target = backup_.native();
        const auto bytes = target.size() * sizeof(wchar_t);
        const auto size = offsetof(FILE_RENAME_INFO, FileName) + bytes + sizeof(wchar_t);
        std::vector<std::uint64_t> buffer((size + sizeof(std::uint64_t) - 1) / sizeof(std::uint64_t));
        auto& move = *reinterpret_cast<FILE_RENAME_INFO*>(buffer.data());
        move.ReplaceIfExists = TRUE;
        move.FileNameLength = static_cast<DWORD>(bytes);
        std::memcpy(move.FileName, target.c_str(), bytes + sizeof(wchar_t));
        if (!SetFileInformationByHandle(file_.get(), FileRenameInfo, &move, static_cast<DWORD>(size))) { refuse(); }
        rotated_ = true;
    }

    fs::path name_, backup_;
    std::optional<windows::LocalPath> directory_;
    std::vector<BY_HANDLE_FILE_INFORMATION> protected_;
    Handle file_;
    bool json_, needs_newline_{}, rotated_{};
};
} // namespace

struct LogWriter::State {
    Handle standard_error;
    std::unique_ptr<LogFile> file;
    std::mutex mutex;
    std::condition_variable changed;
    std::optional<std::string> pending;
    std::optional<RecordResult> result;
    bool stopping{};

    static unsigned __stdcall run(void* context) noexcept {
        const std::unique_ptr<std::shared_ptr<State>> parameter(static_cast<std::shared_ptr<State>*>(context));
        const auto state = std::move(*parameter);
        std::unique_lock lock(state->mutex);
        while (!state->stopping) {
            state->changed.wait(lock, [&] { return state->stopping || state->pending.has_value(); });
            if (state->stopping) { break; }
            auto line = std::move(*state->pending);
            state->pending.reset();
            lock.unlock();
            auto outcome = RecordResult::unwritten;
            try {
                outcome = state->file ? state->file->append(line) : write_record(state->standard_error.get(), line);
            } catch (...) { /* A failed record is reported to the logger owner. */ }
            lock.lock();
            state->result = outcome;
            state->changed.notify_all();
        }
        --active_workers;
        return 0;
    }
};

struct LogWriter::Worker {
    std::shared_ptr<State> state;
    Handle thread;
};

LogWriter::LogWriter(std::shared_ptr<State> state) : worker_(std::make_unique<Worker>()) {
    auto parameter = std::make_unique<std::shared_ptr<State>>(state);
    if (active_workers.fetch_add(1) >= 8) {
        --active_workers;
        throw std::runtime_error("Cannot start Windows log writer");
    }
    worker_->thread.reset(reinterpret_cast<HANDLE>(_beginthreadex(nullptr, 0, State::run, parameter.get(), 0, nullptr)));
    if (!worker_->thread) {
        --active_workers;
        throw std::runtime_error("Cannot start Windows log writer");
    }
    (void)parameter.release();
    worker_->state = std::move(state);
}

LogWriter::LogWriter(const std::string& path, const std::vector<std::string>& protected_paths, bool json)
    : LogWriter([&] {
        auto state = std::make_shared<State>();
        state->file = std::make_unique<LogFile>(path, protected_paths, json);
        return state;
    }()) {}

std::unique_ptr<LogWriter> LogWriter::standard_error() {
    auto output = duplicate_stderr();
    if (!output) { return {}; }
    auto state = std::make_shared<State>();
    state->standard_error = std::move(output);
    return std::unique_ptr<LogWriter>(new LogWriter(std::move(state)));
}

RecordResult LogWriter::write(std::string_view record, const std::atomic<LogClock::time_point>& shutdown) const noexcept {
    try {
        auto& state = *worker_->state;
        std::unique_lock lock(state.mutex);
        if (state.stopping) { return RecordResult::disconnected; }
        if (LogClock::now() >= shutdown.load()) { return RecordResult::shutdown; }
        state.pending.emplace(record);
        state.result.reset();
        state.changed.notify_one();
        const auto deadline = LogClock::now() + record_budget;
        while (!state.result && !state.stopping) {
            const auto now = LogClock::now();
            if (now >= std::min(deadline, shutdown.load())) {
                state.stopping = true;
                state.changed.notify_all();
                (void)CancelSynchronousIo(worker_->thread.get());
                return now >= shutdown.load() ? RecordResult::shutdown : RecordResult::disconnected;
            }
            state.changed.wait_until(lock, std::min({deadline, shutdown.load(), now + 20ms}));
        }
        return state.result.value_or(RecordResult::disconnected);
    } catch (...) { return RecordResult::unwritten; }
}

LogWriter::~LogWriter() { finish(LogClock::now()); }

void LogWriter::finish(LogClock::time_point deadline) noexcept {
    if (!worker_ || !worker_->thread) { return; }
    auto& state = *worker_->state;
    {
        const std::lock_guard lock(state.mutex);
        state.stopping = true;
        state.changed.notify_all();
    }
    (void)CancelSynchronousIo(worker_->thread.get());
    const auto remaining = std::max(0ms, std::chrono::ceil<std::chrono::milliseconds>(deadline - LogClock::now()));
    (void)WaitForSingleObject(worker_->thread.get(), static_cast<DWORD>(remaining.count()));
    worker_->thread.reset();
}

void write_diagnostic_to_stderr(std::string_view line) noexcept {
    try {
        auto writer = LogWriter::standard_error();
        if (!writer) { return; }
        const std::atomic deadline{LogClock::now() + 25ms};
        (void)writer->write(line, deadline);
        writer->finish(deadline.load());
    } catch (...) { /* Best effort diagnostics. */ }
}
} // namespace dc24h::logging
