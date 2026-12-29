#include "dc24h/platform/windows.hpp"

#include <aclapi.h>
#include <sddl.h>
#include <node_api.h>
#include <array>
#include <cstring>
#include <stdexcept>

namespace {
namespace fs = std::filesystem;
using namespace dc24h::windows;
constexpr DWORD max_bytes = 8 * 1024 * 1024;

struct MissingFile : std::runtime_error { MissingFile() : std::runtime_error("Missing private file") {} };
[[noreturn]] void refused() { throw std::runtime_error("Windows private file operation refused"); }
void checked(napi_status status) { if (status != napi_ok) { refused(); } }

struct PrivateFile {
    LocalPath parent;
    Handle file;
    bool append{};
};

struct Arguments {
    napi_env env;
    std::array<napi_value, 5> values{};

    Arguments(napi_env environment, napi_callback_info info, std::size_t count) : env(environment) {
        auto provided = values.size();
        checked(napi_get_cb_info(env, info, &provided, values.data(), nullptr, nullptr));
        if (provided != count) { refused(); }
    }

    std::wstring string(std::size_t index) const {
        std::size_t count{};
        checked(napi_get_value_string_utf16(env, values[index], nullptr, 0, &count));
        if (!count || count > 32767) { refused(); }
        std::u16string result(count, 0);
        checked(napi_get_value_string_utf16(env, values[index], result.data(), result.size() + 1, &count));
        if (result.find(u'\0') != result.npos) { refused(); }
        return {result.begin(), result.end()};
    }

    int number(std::size_t index) const {
        double value{};
        checked(napi_get_value_double(env, values[index], &value));
        if (!(value >= -1 && value <= max_bytes) || value != static_cast<int>(value)) { refused(); }
        return static_cast<int>(value);
    }

    PrivateFile& file() const {
        void* value{};
        checked(napi_get_value_external(env, values[0], &value));
        if (!value) { refused(); }
        return *static_cast<PrivateFile*>(value);
    }
};

napi_value number(napi_env env, double value) {
    napi_value result{};
    checked(napi_create_double(env, value, &result));
    return result;
}

template<class Work>
napi_value perform(napi_env env, Work work) noexcept {
    try { return work(); }
    catch (const MissingFile&) { napi_throw_error(env, "ENOENT", "Missing private file"); }
    catch (...) { napi_throw_error(env, nullptr, "Windows private file operation refused"); }
    return nullptr;
}

bool is_admin() {
    alignas(DWORD) std::array<BYTE, SECURITY_MAX_SID_SIZE> sid{};
    DWORD size = static_cast<DWORD>(sid.size());
    BOOL member{};
    return CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, sid.data(), &size) &&
        CheckTokenMembership(nullptr, sid.data(), &member) && member;
}

void assign_administrator_owner(HANDLE file) {
    alignas(DWORD) std::array<BYTE, SECURITY_MAX_SID_SIZE> sid{};
    DWORD size = static_cast<DWORD>(sid.size());
    if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, sid.data(), &size) ||
        SetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, sid.data(), nullptr, nullptr, nullptr) != ERROR_SUCCESS) { refused(); }
}

std::wstring as_sid(PSID sid) {
    PWSTR label{};
    if (!IsValidSid(sid) || !ConvertSidToStringSidW(sid, &label)) { refused(); }
    const std::unique_ptr<void, decltype(&LocalFree)> guard(label, LocalFree);
    return label;
}

std::wstring remote_sid() {
    alignas(DWORD) std::array<BYTE, SECURITY_MAX_SID_SIZE> sid{};
    std::array<wchar_t, 256> domain{};
    DWORD size = static_cast<DWORD>(sid.size()), length = static_cast<DWORD>(domain.size());
    SID_NAME_USE use{};
    return LookupAccountNameW(nullptr, L"NT SERVICE\\dc24h-remote", sid.data(), &size, domain.data(), &length, &use)
        ? as_sid(sid.data()) : std::wstring{};
}

void private_acl(HANDLE file) {
    static const auto caller = current_sid();
    static const auto remote = is_admin() ? remote_sid() : std::wstring{};
    PSID owner{};
    PACL acl{};
    PSECURITY_DESCRIPTOR descriptor{};
    if (GetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                        &owner, nullptr, &acl, nullptr, &descriptor) != ERROR_SUCCESS) { refused(); }
    const std::unique_ptr<void, decltype(&LocalFree)> guard(descriptor, LocalFree);
    const auto trusted = [&](PSID sid) {
        const auto name = as_sid(sid);
        return name == caller || name == L"S-1-5-18" || name == L"S-1-5-32-544" || name == remote;
    };
    if (!owner || !acl || !trusted(owner)) { refused(); }
    for (DWORD i = 0; i < acl->AceCount; ++i) {
        void* raw{};
        if (!GetAce(acl, i, &raw)) { refused(); }
        auto* ace = static_cast<ACCESS_ALLOWED_ACE*>(raw);
        if (ace->Header.AceType == ACCESS_DENIED_ACE_TYPE) { continue; }
        if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE || !trusted(&ace->SidStart)) { refused(); }
    }
}

fs::path local_path(std::wstring text) {
    if (text.size() < 4 || text[1] != L':' || text[2] != L'\\' || text.find(L'/') != text.npos ||
        text.find_first_of(L":*?\"<>|", 2) != text.npos) { refused(); }
    const fs::path path(std::move(text));
    if (!path.is_absolute() || path.native() != path.lexically_normal().native() || path.filename().empty()) { refused(); }
    for (const auto& part : path.relative_path()) {
        const auto& component = part.native();
        if (component.empty() || component.back() == L'.' || component.back() == L' ' ||
            component.find_first_of(L"\r\n\t") != component.npos) { refused(); }
    }
    return path;
}

LocalPath private_directory(const fs::path& path) {
    auto directory = open_local(path, true, false);
    Handle access(CreateFileW(path.c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (access.get() == INVALID_HANDLE_VALUE) { refused(); }
    private_acl(access.get());
    std::array<wchar_t, MAX_PATH> type{};
    if (!GetVolumeInformationByHandleW(access.get(), nullptr, 0, nullptr, nullptr, nullptr,
                                       type.data(), static_cast<DWORD>(type.size())) || std::wstring_view(type.data()) != L"NTFS") { refused(); }
    return std::move(*directory);
}

BY_HANDLE_FILE_INFORMATION private_stat(HANDLE file) {
    BY_HANDLE_FILE_INFORMATION state{};
    if (!file || file == INVALID_HANDLE_VALUE || GetFileType(file) != FILE_TYPE_DISK ||
        !GetFileInformationByHandle(file, &state) || (state.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
        state.nNumberOfLinks != 1 || state.nFileSizeHigh || state.nFileSizeLow > max_bytes) { refused(); }
    private_acl(file);
    return state;
}

Handle leaf(const fs::path& path, DWORD access, DWORD mode = OPEN_EXISTING, DWORD extra_flags = 0, bool move = false) {
    Handle file(CreateFileW(path.c_str(), access | READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | (move ? FILE_SHARE_DELETE : 0), nullptr, mode,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS | extra_flags, nullptr));
    if (file.get() == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND) { throw MissingFile(); }
    (void)private_stat(file.get());
    return file;
}

napi_value state(napi_env env, HANDLE file) {
    const auto info = private_stat(file);
    FILE_BASIC_INFO details{};
    if (!GetFileInformationByHandleEx(file, FileBasicInfo, &details, sizeof(details))) { refused(); }
    napi_value result{};
    checked(napi_create_object(env, &result));
    for (const auto& [key, value] : std::array<std::pair<const char*, DWORD>, 2>{
             {{"dev", info.dwVolumeSerialNumber}, {"size", info.nFileSizeLow}}}) {
        checked(napi_set_named_property(env, result, key, number(env, value)));
    }
    for (const auto& [key, value] : std::array<std::pair<const char*, uint64_t>, 3>{
             {{"ino", (static_cast<uint64_t>(info.nFileIndexHigh) << 32) | info.nFileIndexLow},
              {"mtimeMs", static_cast<uint64_t>(details.LastWriteTime.QuadPart)},
              {"ctimeMs", static_cast<uint64_t>(details.ChangeTime.QuadPart)}}}) {
        napi_value exact{};
        checked(napi_create_bigint_uint64(env, value, &exact));
        checked(napi_set_named_property(env, result, key, exact));
    }
    return result;
}

napi_value directory(napi_env env, napi_callback_info info) {
    return perform(env, [&]() -> napi_value {
        (void)private_directory(local_path(Arguments(env, info, 1).string(0)));
        return nullptr;
    });
}

napi_value path_stat(napi_env env, napi_callback_info info) {
    return perform(env, [&] {
        const auto path = local_path(Arguments(env, info, 1).string(0));
        const auto parent = private_directory(path.parent_path());
        const auto file = leaf(path, 0);
        return state(env, file.get());
    });
}

void release_handle(napi_env, void* value, void*) { delete static_cast<PrivateFile*>(value); }

napi_value expose_handle(napi_env env, LocalPath parent, Handle file, bool append = false) {
    auto holder = std::make_unique<PrivateFile>(PrivateFile{std::move(parent), std::move(file), append});
    napi_value result{};
    checked(napi_create_external(env, holder.get(), release_handle, nullptr, &result));
    (void)holder.release();
    return result;
}

napi_value open(napi_env env, napi_callback_info info) {
    return perform(env, [&] {
        const Arguments args(env, info, 2);
        const auto path = local_path(args.string(0));
        const auto mode = args.string(1);
        auto parent = private_directory(path.parent_path());
        Handle file;
        if (mode == L"append") { file = leaf(path, GENERIC_READ | GENERIC_WRITE, OPEN_EXISTING, FILE_FLAG_WRITE_THROUGH); }
        else if (mode == L"create") {
            const bool administrator = is_admin();
            file = leaf(path, GENERIC_WRITE | (administrator ? WRITE_OWNER : 0), CREATE_NEW, FILE_FLAG_WRITE_THROUGH);
            if (administrator) { assign_administrator_owner(file.get()); }
        }
        else if (mode == L"read") { file = leaf(path, GENERIC_READ); }
        else { refused(); }
        return expose_handle(env, std::move(parent), std::move(file), mode == L"append");
    });
}

napi_value lease(napi_env env, napi_callback_info info) {
    return perform(env, [&] {
        const auto path = local_path(Arguments(env, info, 1).string(0));
        auto parent = private_directory(path);
        const auto lock = path / L".remote.lock";
        const bool administrator = is_admin();
        Handle file(CreateFileW(lock.c_str(), GENERIC_READ | GENERIC_WRITE | (administrator ? WRITE_OWNER : 0), 0, nullptr, OPEN_ALWAYS,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr));
        const bool existing = GetLastError() == ERROR_ALREADY_EXISTS;
        if (private_stat(file.get()).nFileSizeLow) { refused(); }
        if (administrator && !existing) { assign_administrator_owner(file.get()); }
        return expose_handle(env, std::move(parent), std::move(file));
    });
}

napi_value service_identity(napi_env env, napi_callback_info info) {
    return perform(env, [&]() -> napi_value {
        (void)Arguments(env, info, 0);
        if (current_sid() != remote_sid()) { refused(); }
        return nullptr;
    });
}

napi_value event_log(napi_env env, napi_callback_info info) {
    return perform(env, [&]() -> napi_value {
        const Arguments args(env, info, 2);
        const auto level = args.number(0);
        const auto message = args.string(1);
        static const auto identity = remote_sid();
        if (identity.empty() || current_sid() != identity || level < 0 || level > 2 || message.size() > 256 ||
            message.find_first_of(L"\r\n") != message.npos) { refused(); }
        static const std::unique_ptr<void, decltype(&DeregisterEventSource)> source(
            RegisterEventSourceW(nullptr, L"dc24h-remote"), DeregisterEventSource);
        constexpr WORD types[]{EVENTLOG_INFORMATION_TYPE, EVENTLOG_WARNING_TYPE, EVENTLOG_ERROR_TYPE};
        const wchar_t* fields[]{message.c_str()};
        if (!source || !ReportEventW(source.get(), types[level], 0, static_cast<DWORD>(level + 1),
                                     nullptr, 1, 0, fields, nullptr)) { refused(); }
        return nullptr;
    });
}

napi_value adopt_enrollment(napi_env env, napi_callback_info info) {
    return perform(env, [&]() -> napi_value {
        if (!is_admin()) { refused(); }
        const auto path = local_path(Arguments(env, info, 1).string(0));
        const auto parent = private_directory(path.parent_path());
        const auto file = leaf(path, WRITE_OWNER);
        assign_administrator_owner(file.get());
        return nullptr;
    });
}

napi_value fd_stat(napi_env env, napi_callback_info info) {
    return perform(env, [&] { return state(env, Arguments(env, info, 1).file().file.get()); });
}

napi_value close(napi_env env, napi_callback_info info) {
    return perform(env, [&]() -> napi_value {
        auto& handle = Arguments(env, info, 1).file();
        handle.file.reset();
        handle.parent.components.clear();
        return nullptr;
    });
}

napi_value flush(napi_env env, napi_callback_info info) {
    return perform(env, [&]() -> napi_value {
        const auto file = Arguments(env, info, 1).file().file.get();
        if (!file || !FlushFileBuffers(file)) { refused(); }
        return nullptr;
    });
}

napi_value transfer(napi_env env, napi_callback_info info, bool write) {
    return perform(env, [&] {
        const Arguments args(env, info, 5);
        const auto& handle = args.file();
        const auto file = handle.file.get();
        if (!file) { refused(); }
        void* buffer{};
        std::size_t capacity{};
        checked(napi_get_buffer_info(env, args.values[1], &buffer, &capacity));
        const auto offset = args.number(2), length = args.number(3), position = args.number(4);
        if (offset < 0 || length < 0 || static_cast<std::size_t>(offset + length) > capacity) { refused(); }
        if (!length) { return number(env, 0); }
        auto* bytes = static_cast<char*>(buffer) + offset;
        DWORD count{};
        if (write && handle.append) {
            // WriteFile chooses EOF atomically from these offsets, including
            // across independently opened ledgers. GENERIC_WRITE also lets
            // the caller synchronously flush the completed append.
            OVERLAPPED end{};
            end.Offset = end.OffsetHigh = MAXDWORD;
            if (position != -1 || !WriteFile(file, bytes, static_cast<DWORD>(length), &count, &end)) { refused(); }
            return number(env, count);
        }
        LARGE_INTEGER saved{}, requested{};
        requested.QuadPart = position;
        if (position >= 0 && (!SetFilePointerEx(file, {}, &saved, FILE_CURRENT) ||
            !SetFilePointerEx(file, requested, nullptr, FILE_BEGIN))) { refused(); }
        const auto success = write ? WriteFile(file, bytes, static_cast<DWORD>(length), &count, nullptr) :
            ReadFile(file, bytes, static_cast<DWORD>(length), &count, nullptr);
        if (position >= 0 && !SetFilePointerEx(file, saved, nullptr, FILE_BEGIN)) { refused(); }
        if (!success) { refused(); }
        return number(env, count);
    });
}

napi_value read(napi_env env, napi_callback_info info) { return transfer(env, info, false); }
napi_value write(napi_env env, napi_callback_info info) { return transfer(env, info, true); }

napi_value rename(napi_env env, napi_callback_info info) {
    return perform(env, [&]() -> napi_value {
        const Arguments args(env, info, 3);
        const auto from = local_path(args.string(0)), to = local_path(args.string(1));
        const auto mode = args.string(2);
        if (from.parent_path() != to.parent_path() || from == to || (mode != L"replace" && mode != L"publish")) { refused(); }
        const auto parent = private_directory(from.parent_path());
        const auto source = leaf(from, GENERIC_WRITE, OPEN_EXISTING, FILE_FLAG_WRITE_THROUGH, true);
        if (mode == L"replace") {
            try { (void)leaf(to, 0); }
            catch (const MissingFile&) {} // Initial state creation also uses this transaction.
        }
        const DWORD flags = MOVEFILE_WRITE_THROUGH | (mode == L"replace" ? MOVEFILE_REPLACE_EXISTING : 0UL);
        if (!MoveFileExW(from.c_str(), to.c_str(), flags) || !FlushFileBuffers(source.get())) { refused(); }
        return nullptr;
    });
}

napi_value unlink(napi_env env, napi_callback_info info) {
    return perform(env, [&]() -> napi_value {
        const auto path = local_path(Arguments(env, info, 1).string(0));
        const auto parent = private_directory(path.parent_path());
        const auto file = leaf(path, DELETE);
        FILE_DISPOSITION_INFO removal{TRUE};
        if (!SetFileInformationByHandle(file.get(), FileDispositionInfo, &removal, sizeof(removal))) { refused(); }
        return nullptr;
    });
}
} // namespace

NAPI_MODULE_INIT() {
    const napi_property_descriptor methods[]{
        {"directory", nullptr, directory, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"stat", nullptr, path_stat, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"open", nullptr, open, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"lease", nullptr, lease, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"serviceIdentity", nullptr, service_identity, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"eventLog", nullptr, event_log, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"adoptEnrollment", nullptr, adopt_enrollment, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"fdStat", nullptr, fd_stat, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"close", nullptr, close, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"flush", nullptr, flush, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"read", nullptr, read, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"write", nullptr, write, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"rename", nullptr, rename, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"unlink", nullptr, unlink, nullptr, nullptr, nullptr, napi_default, nullptr},
    };
    return perform(env, [&] {
        checked(napi_define_properties(env, exports, std::size(methods), methods));
        return exports;
    });
}
