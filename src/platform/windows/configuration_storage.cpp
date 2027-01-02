#include "../../configuration/internal.hpp"
#include "dc24h/platform/windows.hpp"

#include <aclapi.h>
#include <openssl/rand.h>

namespace dc24h::configuration::detail {
namespace {
[[noreturn]] void storage_error() { throw std::runtime_error("Cannot persist live Windows configuration"); }

fs::path temporary_file(const fs::path& directory) {
    std::array<unsigned char, 12> random{};
    if (RAND_bytes(random.data(), static_cast<int>(random.size())) != 1) { storage_error(); }
    constexpr wchar_t hex[] = L"0123456789abcdef";
    std::wstring name = L".dc24h-";
    for (const auto byte : random) {
        name += hex[byte >> 4];
        name += hex[byte & 15];
    }
    return directory / name;
}

void copy_dacl(HANDLE from, HANDLE to) {
    PACL acl{};
    PSECURITY_DESCRIPTOR descriptor{};
    if (GetSecurityInfo(from, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, &acl, nullptr,
                        &descriptor) != ERROR_SUCCESS) { storage_error(); }
    const std::unique_ptr<void, decltype(&LocalFree)> memory(descriptor, LocalFree);
    SECURITY_DESCRIPTOR_CONTROL control{};
    DWORD revision{};
    if (!acl || !GetSecurityDescriptorControl(descriptor, &control, &revision)) { storage_error(); }
    const auto flags = DACL_SECURITY_INFORMATION | (control & SE_DACL_PROTECTED ?
        PROTECTED_DACL_SECURITY_INFORMATION : UNPROTECTED_DACL_SECURITY_INFORMATION);
    if (SetSecurityInfo(to, SE_FILE_OBJECT, flags, nullptr, nullptr, acl, nullptr) != ERROR_SUCCESS) { storage_error(); }
}

bool unchanged(const BY_HANDLE_FILE_INFORMATION& a, const BY_HANDLE_FILE_INFORMATION& b) noexcept {
    return a.dwVolumeSerialNumber == b.dwVolumeSerialNumber && a.nFileIndexHigh == b.nFileIndexHigh &&
        a.nFileIndexLow == b.nFileIndexLow && a.nFileSizeHigh == b.nFileSizeHigh && a.nFileSizeLow == b.nFileSizeLow &&
        CompareFileTime(&a.ftLastWriteTime, &b.ftLastWriteTime) == 0;
}
} // namespace

void persist_live_file(const std::string& filename, std::string_view bytes, std::string_view expected) {
    const auto path = resolved_ini_path(filename).lexically_normal();
    if (bytes.size() > max_file_bytes) { storage_error(); }
    const auto directory = windows::open_local(path.parent_path(), true, true);
    auto current = windows::open_local(path, false, true);
    const auto before = current->information;
    if (before.nFileSizeHigh || before.nFileSizeLow > max_file_bytes) { storage_error(); }
    if (windows::read_file(*current, static_cast<DWORD>(max_file_bytes), true) != expected) {
        throw StaleReview();
    }

    const auto temporary = temporary_file(path.parent_path());
    windows::Handle output(CreateFileW(temporary.c_str(), GENERIC_WRITE | WRITE_DAC, 0, nullptr,
        CREATE_NEW, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (output.get() == INVALID_HANDLE_VALUE) { storage_error(); }
    try {
        DWORD written{};
        if (!WriteFile(output.get(), bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr) ||
            written != bytes.size()) { storage_error(); }
        copy_dacl(current->get(), output.get());
        windows::check_acl(output.get());
        if (!FlushFileBuffers(output.get())) { storage_error(); }
        output.reset();
        current.reset();
        for (int attempt = 0; attempt < 5; ++attempt) {
            auto checked = windows::open_local(path, false, true);
            if (!unchanged(before, checked->information)) { throw StaleReview(); }
            // Release the leaf so Windows can replace it. The protected directory
            // stays pinned and the two live writers serialize their own updates.
            checked.reset();
            if (MoveFileExW(temporary.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) { return; }
            if (GetLastError() != ERROR_SHARING_VIOLATION) { break; }
            Sleep(10);
        }
        storage_error();
    } catch (...) {
        output.reset();
        (void)DeleteFileW(temporary.c_str());
        throw;
    }
}

} // namespace dc24h::configuration::detail
