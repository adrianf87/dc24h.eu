#include "dc24h/platform/windows.hpp"
#include "dc24h/security/secret_file.hpp"

#include <aclapi.h>
#include <sddl.h>
#include <openssl/crypto.h>
#include <algorithm>
#include <array>
#include <vector>

namespace dc24h::windows {
namespace {
[[noreturn]] void fail() { throw std::runtime_error("Untrusted or unreadable local file"); }

std::wstring sid_string(PSID sid) {
    wchar_t* text{};
    if (!ConvertSidToStringSidW(sid, &text)) { fail(); }
    const std::unique_ptr<void, decltype(&LocalFree)> guard(text, LocalFree);
    return text;
}

std::wstring lookup_sid(const wchar_t* account) {
    alignas(DWORD) BYTE sid[SECURITY_MAX_SID_SIZE]{};
    wchar_t domain[256]{};
    DWORD size = sizeof sid, length = std::size(domain);
    SID_NAME_USE use{};
    return LookupAccountNameW(nullptr, account, sid, &size, domain, &length, &use) ? sid_string(sid) : L"";
}

bool gateway_directory_traversal(HANDLE file, const ACCESS_ALLOWED_ACE& ace, const std::wstring& sid) {
    constexpr DWORD allowed = FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    BY_HANDLE_FILE_INFORMATION info{};
    return ace.Header.AceFlags == 0 && (ace.Mask & ~allowed) == 0 &&
        GetFileInformationByHandle(file, &info) && (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
        (sid == lookup_sid(L"NT SERVICE\\dc24h-webadmin") || sid == lookup_sid(L"NT SERVICE\\dc24h-remote") ||
         sid == lookup_sid(L"NT SERVICE\\dc24h-stage4"));
}

void check_access_acl(HANDLE file, bool read_only_service, const PipeTokenPrincipals* principals) {
    PSID owner{};
    PACL acl{};
    PSECURITY_DESCRIPTOR descriptor{};
    if (GetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                        &owner, nullptr, &acl, nullptr, &descriptor) != ERROR_SUCCESS) { fail(); }
    const std::unique_ptr<void, decltype(&LocalFree)> guard(descriptor, LocalFree);
    const auto caller = principals ? principals->authority : current_sid();
    auto service = principals ? principals->gateway : service_sid();
    if (!principals && caller.starts_with(L"S-1-5-80-") && caller != service) { service.clear(); }
    const auto trusted = [&](const std::wstring& id) {
        return id == caller || id == L"S-1-5-18" || id == L"S-1-5-32-544" || (!service.empty() && id == service);
    };
    if (!acl || !owner) { fail(); }
    const auto owner_sid = sid_string(owner);
    if (!trusted(owner_sid) || (read_only_service && owner_sid == service)) { fail(); }
    for (DWORD i = 0; i < acl->AceCount; ++i) {
        void* raw{};
        if (!GetAce(acl, i, &raw)) { fail(); }
        const auto ace = static_cast<ACCESS_ALLOWED_ACE*>(raw);
        if (ace->Header.AceType == ACCESS_DENIED_ACE_TYPE) { continue; }
        if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE) { fail(); }
        const auto id = sid_string(&ace->SidStart);
        if (!trusted(id) && (principals || !gateway_directory_traversal(file, *ace, id))) { fail(); }
        constexpr DWORD permits_write = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES |
            FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL;
        if (read_only_service && id == service && (ace->Mask & permits_write)) { fail(); }
    }
}
} // namespace

void check_acl(HANDLE file, bool read_only_service) { check_access_acl(file, read_only_service, nullptr); }

void check_private_service_file_acl(HANDLE file) {
    const PipeTokenPrincipals principals{current_sid(), {}};
    check_access_acl(file, true, &principals);
}

std::wstring wide(std::string_view text) {
    if (text.empty() || text.size() > 32767 || text.find('\0') != text.npos) { fail(); }
    const auto bytes = static_cast<int>(text.size());
    const int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), bytes, nullptr, 0);
    std::wstring result(size, 0);
    if (!size || MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), bytes, result.data(), size) != size) { fail(); }
    return result;
}

std::string utf8(std::wstring_view text) {
    if (text.empty() || text.size() > 32767) { fail(); }
    const auto count = static_cast<int>(text.size());
    auto size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), count, nullptr, 0, nullptr, nullptr);
    std::string result(size, 0);
    if (!size || WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), count, result.data(), size, nullptr, nullptr) != size) { fail(); }
    return result;
}

std::wstring user_sid(HANDLE token) {
    DWORD size{};
    GetTokenInformation(token, TokenUser, nullptr, 0, &size);
    std::vector<unsigned char> data(size);
    if (!GetTokenInformation(token, TokenUser, data.data(), size, &size)) { fail(); }
    return sid_string(reinterpret_cast<TOKEN_USER*>(data.data())->User.Sid);
}
std::wstring current_sid() {
    HANDLE value{};
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &value)) { fail(); }
    const Handle token(value);
    return user_sid(token.get());
}
std::wstring service_sid() {
    return lookup_sid(L"NT SERVICE\\dc24h");
}

std::optional<LocalPath> open_local(const std::filesystem::path& path, bool directory, bool restricted, bool allow_missing) {
    namespace fs = std::filesystem;
    const auto absolute = fs::absolute(path).lexically_normal();
    if (absolute.root_name().native().size() != 2 || GetDriveTypeW(absolute.root_path().c_str()) != DRIVE_FIXED ||
        absolute.filename().empty()) { fail(); }
    // Hold each directory without FILE_SHARE_DELETE so a junction cannot be
    // substituted between the ancestor check and the final handle open.
    LocalPath opened;
    fs::path current = absolute.root_path();
    for (const auto& part : absolute.relative_path()) {
        if (part.native().find(L':') != std::wstring::npos || part == L"..") { fail(); }
        current /= part;
        const bool leaf = current == absolute;
        const bool folder = !leaf || directory;
        Handle file(CreateFileW(current.c_str(), folder ? FILE_READ_ATTRIBUTES | (leaf && restricted ? READ_CONTROL : 0) : GENERIC_READ,
            folder ? FILE_SHARE_READ | FILE_SHARE_WRITE : FILE_SHARE_READ, nullptr, OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr));
        if (file.get() == INVALID_HANDLE_VALUE) {
            const auto code = GetLastError();
            if (allow_missing && (code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND)) { return {}; }
            fail();
        }
        if (GetFileType(file.get()) != FILE_TYPE_DISK || !GetFileInformationByHandle(file.get(), &opened.information) ||
            (opened.information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
            bool(opened.information.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != folder) { fail(); }
        opened.components.push_back(std::move(file));
    }
    if (opened.components.empty() || (!directory && opened.information.nNumberOfLinks != 1)) { fail(); }
    if (restricted) { check_acl(opened.get()); }
    return opened;
}

std::string read_file(const LocalPath& file, DWORD limit, bool allow_empty) {
    const auto& info = file.information;
    if (info.nFileSizeHigh || (!allow_empty && !info.nFileSizeLow) || info.nFileSizeLow > limit) { fail(); }
    std::string result(info.nFileSizeLow, '\0');
    if (result.empty()) { return result; }
    DWORD count{};
    if (!ReadFile(file.get(), result.data(), info.nFileSizeLow, &count, nullptr) || count != info.nFileSizeLow) {
        OPENSSL_cleanse(result.data(), result.size());
        fail();
    }
    return result;
}

std::string read_file(const std::string& path, DWORD limit, bool restricted, bool allow_empty) {
    auto file = open_local(wide(path), false, restricted);
    return read_file(*file, limit, allow_empty);
}

std::string read_pipe_token_file(const std::string& path, const PipeTokenPrincipals& principals) {
    auto file = open_local(wide(path), false, false);
    check_access_acl(file->get(), true, &principals);
    auto data = read_file(*file, 66);
    if (data.ends_with('\n')) {
        data.pop_back();
        if (data.ends_with('\r')) { data.pop_back(); }
    }
    return data;
}

std::string read_gateway_runtime_file(const std::string& path) {
    auto file = open_local(wide(path), false, false);
    auto caller = current_sid();
    if (caller == lookup_sid(L"NT SERVICE\\dc24h-webadmin") || caller == lookup_sid(L"NT SERVICE\\dc24h-remote")) {
        const PipeTokenPrincipals principals{L"S-1-5-32-544", std::move(caller)};
        check_access_acl(file->get(), true, &principals);
    } else {
        check_private_service_file_acl(file->get());
    }
    return read_file(*file, 64 * 1024);
}
} // namespace dc24h::windows

namespace dc24h::security {
std::string read_private_secret(const std::string& path) {
    auto data = windows::read_file(path, 4096);
    if (data.ends_with('\n')) {
        data.pop_back();
        if (data.ends_with('\r')) { data.pop_back(); }
    }
    if (data.empty() || std::any_of(data.begin(), data.end(), [](unsigned char ch) { return ch < 32 || ch == 127; })) {
        OPENSSL_cleanse(data.data(), data.size());
        throw std::runtime_error("Invalid private secret");
    }
    return data;
}
} // namespace dc24h::security
