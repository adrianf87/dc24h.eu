#include "../../database/backup/destination.hpp"
#include "dc24h/platform/windows.hpp"

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <openssl/rand.h>
#include <sddl.h>

namespace dc24h::database::backup_detail {
namespace {
namespace fs = std::filesystem;

fs::path local_path(const std::string& path) {
    if (path.empty() || path.size() > 4096) { refuse(); }
    const fs::path name(windows::wide(path));
    if (name.filename().empty() || name.filename() == L"." || name.filename() == L".." ||
        (!name.root_name().empty() && !name.has_root_directory())) { refuse(); }
    const auto full = fs::absolute(name).lexically_normal();
    for (const auto& part : full.relative_path()) {
        const auto& text = part.native();
        if (text.empty() || text.ends_with(L' ') || text.ends_with(L'.') ||
            text.find_first_of(L":*?\"<>|") != text.npos ||
            std::ranges::any_of(text, [](wchar_t character) { return character < 32; })) { refuse(); }
    }
    return full;
}

windows::LocalPath private_directory(const fs::path& path) {
    auto directory = windows::open_local(path, true, true);
    windows::check_private_service_file_acl(directory->get());
    std::array<wchar_t, 16> filesystem{};
    if (!GetVolumeInformationByHandleW(directory->get(), nullptr, 0, nullptr, nullptr, nullptr,
        filesystem.data(), static_cast<DWORD>(filesystem.size())) || std::wstring_view(filesystem.data()) != L"NTFS") {
        refuse();
    }
    return std::move(*directory);
}

std::wstring staged_filename() {
    std::array<unsigned char, 16> random{};
    if (RAND_bytes(random.data(), static_cast<int>(random.size())) != 1) { refuse(); }
    constexpr std::wstring_view digits = L"0123456789abcdef";
    std::wstring result = L".dc24h-backup-";
    for (const auto byte : random) {
        result.push_back(digits[byte >> 4U]);
        result.push_back(digits[byte & 15U]);
    }
    return result;
}

struct StagedFile {
    windows::Handle handle;
    bool published{};

    ~StagedFile() {
        if (handle && handle.get() != INVALID_HANDLE_VALUE && !published) {
            FILE_DISPOSITION_INFO removal{TRUE};
            (void)SetFileInformationByHandle(handle.get(), FileDispositionInfo, &removal, sizeof(removal));
        }
    }
};
} // namespace

struct Destination::Native {
    explicit Native(const std::string& path) : filename(local_path(path)), directory(private_directory(filename.parent_path())) {
        if (GetFileAttributesW(filename.c_str()) != INVALID_FILE_ATTRIBUTES || GetLastError() != ERROR_FILE_NOT_FOUND) {
            refuse();
        }
        const auto acl = L"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + windows::current_sid() + L")";
        PSECURITY_DESCRIPTOR descriptor{};
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(acl.c_str(), SDDL_REVISION_1, &descriptor, nullptr)) { refuse(); }
        const std::unique_ptr<void, decltype(&LocalFree)> cleanup(descriptor, LocalFree);
        SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), descriptor, FALSE};
        const auto staged = filename.parent_path() / staged_filename();
        file.handle.reset(CreateFileW(staged.c_str(), GENERIC_WRITE | READ_CONTROL | DELETE, 0, &attributes,
            CREATE_NEW, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        BY_HANDLE_FILE_INFORMATION stat{};
        if (file.handle.get() == INVALID_HANDLE_VALUE || GetFileType(file.handle.get()) != FILE_TYPE_DISK ||
            !GetFileInformationByHandle(file.handle.get(), &stat) || stat.nNumberOfLinks != 1 ||
            (stat.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) { refuse(); }
        windows::check_private_service_file_acl(file.handle.get());
    }

    fs::path filename;
    windows::LocalPath directory;
    StagedFile file;
};

Destination::Destination(const std::string& path) : native(std::make_unique<Native>(path)), digest(EVP_MD_CTX_new()) {
    if (!digest || EVP_DigestInit_ex(digest, EVP_sha256(), nullptr) != 1) { abandon(); refuse(); }
}

Destination::~Destination() { abandon(); }

void Destination::abandon() noexcept {
    EVP_MD_CTX_free(digest);
    digest = nullptr;
    native.reset();
}

void Destination::write(std::string_view bytes) {
    while (!bytes.empty()) {
        DWORD written_bytes{};
        const auto count = static_cast<DWORD>(bytes.size()); // emit() already limits a backup to 32 MiB.
        if (!WriteFile(native->file.handle.get(), bytes.data(), count, &written_bytes, nullptr) || !written_bytes) { refuse(); }
        bytes.remove_prefix(written_bytes);
    }
}

void Destination::flush() {
    if (!FlushFileBuffers(native->file.handle.get())) { refuse(); }
}

void Destination::publish() {
    windows::check_private_service_file_acl(native->directory.get());
    const auto& target = native->filename.native();
    const auto filename_bytes = target.size() * sizeof(wchar_t);
    const auto length = offsetof(FILE_RENAME_INFO, FileName) + filename_bytes + sizeof(wchar_t);
    std::vector<std::uint64_t> buffer((length + sizeof(std::uint64_t) - 1) / sizeof(std::uint64_t));
    auto& rename = *reinterpret_cast<FILE_RENAME_INFO*>(buffer.data());
    rename.ReplaceIfExists = FALSE;
    rename.FileNameLength = static_cast<DWORD>(filename_bytes);
    std::memcpy(rename.FileName, target.c_str(), filename_bytes + sizeof(wchar_t));
    if (!SetFileInformationByHandle(native->file.handle.get(), FileRenameInfo, &rename, static_cast<DWORD>(length))) {
        refuse();
    }
    native->file.published = true;
}

std::string read_backup_bytes(const std::string& path) {
    const auto filename = local_path(path);
    const auto directory = private_directory(filename.parent_path());
    const auto file = windows::open_local(filename, false, false);
    windows::check_private_service_file_acl(file->get());
    if (file->information.nFileSizeLow < 48) { refuse(); }
    return windows::read_file(*file, static_cast<DWORD>(max_backup_bytes));
}
} // namespace dc24h::database::backup_detail
