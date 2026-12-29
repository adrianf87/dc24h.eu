#include "../../operations/stage4/maxmind_files.hpp"

#include <aclapi.h>
#include <fcntl.h>
#include <io.h>
#include <openssl/rand.h>
#include <sddl.h>
#include <algorithm>
#include <array>
#include <limits>
#include <stdexcept>
#include <system_error>

namespace dc24h::stage4::maxmind::files {
namespace {
namespace fs = std::filesystem;

void admin_owner(HANDLE file) {
    std::array<BYTE, SECURITY_MAX_SID_SIZE> sid{};
    DWORD size = static_cast<DWORD>(sid.size());
    if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, sid.data(), &size) ||
        SetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, sid.data(), nullptr, nullptr, nullptr) != ERROR_SUCCESS) {
        throw std::runtime_error("Cannot set MaxMind file owner");
    }
    windows::check_acl(file, true);
}

Descriptor new_file(const fs::path& path, bool temporary, bool admin_only = false) {
    auto directory = windows::open_local(path.parent_path(), true, true);
    windows::check_acl(directory->get(), true);
    PSECURITY_DESCRIPTOR raw{};
    if (admin_only && !ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)", SDDL_REVISION_1, &raw, nullptr)) {
        throw std::runtime_error("Cannot protect MaxMind automatic credentials");
    }
    const std::unique_ptr<void, decltype(&LocalFree)> descriptor_guard(raw, LocalFree);
    SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), raw, FALSE};
    const DWORD access = GENERIC_READ | GENERIC_WRITE | WRITE_OWNER | (temporary ? DELETE : 0);
    windows::Handle file(CreateFileW(path.c_str(), access, 0, admin_only ? &security : nullptr, CREATE_NEW,
        FILE_FLAG_OPEN_REPARSE_POINT | (temporary ? FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE : 0), nullptr));
    if (file.get() == INVALID_HANDLE_VALUE) { throw std::runtime_error("Cannot create staged MaxMind file"); }
    admin_owner(file.get());
    const auto descriptor = _open_osfhandle(reinterpret_cast<std::intptr_t>(file.get()), _O_RDWR | _O_BINARY | _O_NOINHERIT);
    if (descriptor < 0) { throw std::runtime_error("Cannot open staged MaxMind file"); }
    (void)file.release();
    return Descriptor(descriptor);
}

void discard(const fs::path& path) noexcept {
    std::error_code ignored;
    fs::remove(path, ignored);
}
} // namespace

Descriptor::~Descriptor() { if (descriptor_ >= 0) { (void)_close(descriptor_); } }

Descriptor spool(const fs::path& directory) { return new_file(directory / (".archive-" + random_hex(16)), true); }
Descriptor create_file(const fs::path& path) { return new_file(path, false); }

void rewind(int file) {
    if (_lseeki64(file, 0, SEEK_SET) != 0) { throw std::runtime_error("Cannot rewind MaxMind archive"); }
}

void reset(int file) {
    if (_chsize_s(file, 0) != 0) { throw std::runtime_error("Cannot reset MaxMind download spool"); }
    rewind(file);
}

void sync_file(int file) {
    if (_commit(file) != 0) { throw std::runtime_error("Cannot sync MaxMind file"); }
}

std::size_t read_block(int file, std::span<char> buffer) {
    const auto length = static_cast<unsigned>(std::min(buffer.size(), std::size_t{std::numeric_limits<int>::max()}));
    const auto count = _read(file, buffer.data(), length);
    if (count < 0) { throw std::runtime_error("Cannot read MaxMind data"); }
    return static_cast<std::size_t>(count);
}

void write_all(int file, std::string_view bytes) {
    while (!bytes.empty()) {
        const auto length = static_cast<unsigned>(std::min(bytes.size(), std::size_t{std::numeric_limits<int>::max()}));
        const auto count = _write(file, bytes.data(), length);
        if (count <= 0) { throw std::runtime_error("Cannot write MaxMind data"); }
        bytes.remove_prefix(static_cast<std::size_t>(count));
    }
}

std::optional<Mapping> map_database(const fs::path& path, std::size_t limit) {
    auto file = windows::open_local(path, false, true, true);
    if (!file || file->information.nFileSizeHigh || !file->information.nFileSizeLow ||
        file->information.nFileSizeLow > limit) { return {}; }
    windows::check_acl(file->get(), true);
    const auto size = file->information.nFileSizeLow;
    return Mapping{std::move(*file), windows::utf8(path.native()), size};
}

void retain_database(const fs::path& source, const fs::path& target) {
    const auto file = windows::open_local(source, false, true);
    windows::check_acl(file->get(), true);
    const auto copy = create_file(target);
    std::array<char, 64U << 10> data{};
    for (DWORD length{};;) {
        if (!ReadFile(file->get(), data.data(), static_cast<DWORD>(data.size()), &length, nullptr)) {
            throw std::runtime_error("Cannot copy MaxMind database");
        }
        if (!length) { break; }
        write_all(copy.get(), {data.data(), length});
    }
    sync_file(copy.get());
}

bool private_directory(const fs::path& path) {
    const auto folder = windows::open_local(path, true, true, true);
    if (!folder) { return false; }
    windows::check_acl(folder->get(), true);
    return true;
}

bool create_directory(const fs::path& path) {
    const auto parent = windows::open_local(path.parent_path(), true, true);
    windows::check_acl(parent->get(), true);
    if (!CreateDirectoryW(path.c_str(), nullptr)) {
        if (GetLastError() == ERROR_ALREADY_EXISTS && private_directory(path)) { return false; }
        throw std::runtime_error("Cannot create MaxMind directory");
    }
    windows::Handle directory(CreateFileW(path.c_str(), READ_CONTROL | WRITE_OWNER, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    BY_HANDLE_FILE_INFORMATION status{};
    if (directory.get() == INVALID_HANDLE_VALUE || !GetFileInformationByHandle(directory.get(), &status) ||
        (status.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) || !(status.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
        throw std::runtime_error("Cannot open new MaxMind directory");
    }
    admin_owner(directory.get());
    return true;
}

void remove_generation(const fs::path& path) noexcept {
    try {
        const auto directory = windows::open_local(path, true, true, true);
        if (!directory) { return; }
        windows::check_acl(directory->get(), true);
        for (const auto& entry : fs::directory_iterator(path)) {
            const auto attributes = GetFileAttributesW(entry.path().c_str());
            if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) {
                return;
            }
        }
        for (const auto& entry : fs::directory_iterator(path)) { discard(entry.path()); }
    } catch (const std::exception&) { return; }
    discard(path);
}

// Windows publishes with a write-through rename after flushing each staged file.
void sync_directory(const fs::path&) {}

std::optional<std::string> read_private_file(const fs::path& path, std::size_t limit) {
    const auto file = windows::open_local(path, false, true, true);
    if (!file) { return {}; }
    windows::check_acl(file->get(), true);
    return windows::read_file(*file, static_cast<DWORD>(limit));
}

void replace_private_file(const fs::path& path, std::string_view bytes) {
    const auto directory = windows::open_local(path.parent_path(), true, true);
    windows::check_acl(directory->get(), true);
    if (const auto previous = windows::open_local(path, false, true, true)) { windows::check_acl(previous->get(), true); }
    const auto temporary = path.parent_path() / (".replace-" + random_hex(16));
    try {
        {
            const auto output = new_file(temporary, false, path.filename() == L"automatic.json");
            write_all(output.get(), bytes);
            sync_file(output.get());
        }
        for (int attempt = 0; attempt < 10; ++attempt) {
            if (MoveFileExW(temporary.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) { return; }
            if (const auto error = GetLastError(); error != ERROR_SHARING_VIOLATION && error != ERROR_ACCESS_DENIED) { break; }
            Sleep(25);
        }
        throw std::runtime_error("Cannot publish MaxMind file");
    } catch (...) {
        discard(temporary);
        throw;
    }
}

std::optional<std::string> read_current(const fs::path& root) { return read_private_file(root / "current", 36); }

void write_current(const fs::path& root, const fs::path& generation) {
    replace_private_file(root / "current", generation.filename().string());
}

std::string random_hex(std::size_t length) {
    std::array<unsigned char, 32> data{};
    if (length > data.size() || RAND_bytes(data.data(), static_cast<int>(length)) != 1) {
        throw std::runtime_error("Cannot generate MaxMind staging name");
    }
    static constexpr std::string_view alphabet = "0123456789abcdef";
    std::string result;
    result.reserve(length * 2);
    for (std::size_t i = 0; i < length; ++i) {
        result += alphabet[data[i] >> 4];
        result += alphabet[data[i] & 15];
    }
    return result;
}
} // namespace dc24h::stage4::maxmind::files
