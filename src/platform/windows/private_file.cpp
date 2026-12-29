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

void check_acl(HANDLE file) {
    PSID owner{};
    PACL acl{};
    PSECURITY_DESCRIPTOR descriptor{};
    if (GetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                        &owner, nullptr, &acl, nullptr, &descriptor) != ERROR_SUCCESS) { fail(); }
    const std::unique_ptr<void, decltype(&LocalFree)> guard(descriptor, LocalFree);
    const auto caller = current_sid();
    const auto service = service_sid();
    const auto trusted = [&](PSID sid) {
        const auto id = sid_string(sid);
        return id == caller || id == L"S-1-5-18" || id == L"S-1-5-32-544" || id == service;
    };
    if (!acl || !owner || !trusted(owner)) { fail(); }
    for (DWORD i = 0; i < acl->AceCount; ++i) {
        void* raw{};
        if (!GetAce(acl, i, &raw)) { fail(); }
        const auto ace = static_cast<ACCESS_ALLOWED_ACE*>(raw);
        if (ace->Header.AceType == ACCESS_DENIED_ACE_TYPE) { continue; }
        if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE || !trusted(&ace->SidStart)) { fail(); }
    }
}
} // namespace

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
    BYTE sid[SECURITY_MAX_SID_SIZE]{};
    wchar_t domain[256]{};
    DWORD size = sizeof sid, length = std::size(domain);
    SID_NAME_USE use{};
    return LookupAccountNameW(nullptr, L"NT SERVICE\\dc24h", sid, &size, domain, &length, &use)
        ? sid_string(sid) : L"";
}

std::string read_file(const std::string& path, DWORD limit, bool restricted, bool allow_empty) {
    namespace fs = std::filesystem;
    const auto absolute = fs::absolute(wide(path)).lexically_normal();
    if (absolute.root_name().native().size() != 2 || GetDriveTypeW(absolute.root_path().c_str()) != DRIVE_FIXED ||
        absolute.filename().empty()) { fail(); }
    // Hold each directory without FILE_SHARE_DELETE so a junction cannot be
    // substituted between the ancestor check and the final handle open.
    std::vector<Handle> directories;
    fs::path current = absolute.root_path();
    BY_HANDLE_FILE_INFORMATION info{};
    for (const auto& part : absolute.relative_path()) {
        if (part.native().find(L':') != std::wstring::npos || part == L"..") { fail(); }
        current /= part;
        const bool leaf = current == absolute;
        Handle file(CreateFileW(current.c_str(), leaf ? GENERIC_READ : FILE_READ_ATTRIBUTES,
            leaf ? FILE_SHARE_READ : FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr));
        if (file.get() == INVALID_HANDLE_VALUE || GetFileType(file.get()) != FILE_TYPE_DISK ||
            !GetFileInformationByHandle(file.get(), &info) || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
            bool(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == leaf) { fail(); }
        directories.push_back(std::move(file));
    }
    if (directories.empty() || info.nNumberOfLinks != 1 || info.nFileSizeHigh || (!allow_empty && !info.nFileSizeLow) ||
        info.nFileSizeLow > limit) { fail(); }
    auto file = directories.back().get();
    if (restricted) { check_acl(file); }
    std::string result(info.nFileSizeLow, '\0');
    if (result.empty()) { return result; }
    DWORD count{};
    if (!ReadFile(file, result.data(), info.nFileSizeLow, &count, nullptr) || count != info.nFileSizeLow) {
        OPENSSL_cleanse(result.data(), result.size());
        fail();
    }
    return result;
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
