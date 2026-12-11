#include "dc24h/security/secret_file.hpp"

#include <openssl/crypto.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <filesystem>
#include <stdexcept>
#include <string_view>

namespace dc24h::security {
namespace {
[[noreturn]] void fail() { throw std::runtime_error("Cannot read private credential file"); }

bool same_file(const struct stat& before, const struct stat& after) noexcept {
    return storage::identity(before) == storage::identity(after) &&
        before.st_mode == after.st_mode && before.st_uid == after.st_uid &&
        before.st_gid == after.st_gid && before.st_nlink == after.st_nlink &&
        before.st_size == after.st_size &&
        before.st_mtim.tv_sec == after.st_mtim.tv_sec && before.st_mtim.tv_nsec == after.st_mtim.tv_nsec &&
        before.st_ctim.tv_sec == after.st_ctim.tv_sec && before.st_ctim.tv_nsec == after.st_ctim.tv_nsec;
}
} // namespace

storage::FileDescriptor open_trusted_directory(const std::filesystem::path& path) {
    if (!path.is_absolute()) { fail(); }
    const auto owner = ::geteuid();
    const auto trusted = [owner](const storage::FileDescriptor& fd) {
        struct stat state{};
        // A trusted sticky directory such as /tmp protects its trusted child.
        return fd && ::fstat(fd.get(), &state) == 0 &&
            (state.st_uid == 0 || state.st_uid == owner) &&
            ((state.st_mode & 0022) == 0 || (state.st_mode & S_ISVTX) != 0);
    };
    constexpr int flags = O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    storage::FileDescriptor directory(::open("/", flags));
    if (!trusted(directory)) { fail(); }
    for (const auto& component : path.relative_path()) {
        if (component.empty()) { continue; }
        storage::FileDescriptor child(::openat(directory.get(), component.c_str(), flags));
        if (!trusted(child)) { fail(); }
        directory = std::move(child);
    }
    return directory;
}

std::string read_private_secret(const std::string& path) {
    if (path.empty() || path.find('\0') != std::string::npos) { fail(); }
    std::error_code error;
    const auto absolute = std::filesystem::absolute(path, error);
    const auto leaf = absolute.filename();
    if (error || leaf.empty()) { fail(); }
    const auto parent = absolute.parent_path();
    const auto owner = ::geteuid();
    const auto directory = open_trusted_directory(parent);
    const storage::FileDescriptor fd(::openat(directory.get(), leaf.c_str(),
        O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY));
    struct stat state{};
    if (!fd || ::fstat(fd.get(), &state) != 0 || !S_ISREG(state.st_mode) || state.st_uid != owner ||
        (state.st_mode & 0077) != 0 || state.st_nlink != 1 || state.st_size < 1 || state.st_size > 4096) {
        fail();
    }
    std::array<char, 4097> buffer{};
    struct Erase { std::array<char, 4097>& value; ~Erase() { OPENSSL_cleanse(value.data(), value.size()); } } erase{buffer};
    std::size_t size = 0;
    for (;;) {
        const auto count = ::read(fd.get(), buffer.data() + size, buffer.size() - size);
        if (count < 0 && errno == EINTR) { continue; }
        if (count < 0) { fail(); }
        if (count == 0) { break; }
        size += static_cast<std::size_t>(count);
        if (size > 4096) { fail(); }
    }
    struct stat after{}, named{}, original_parent{}, current_parent{};
    const auto current_directory = open_trusted_directory(parent);
    if (size != static_cast<std::size_t>(state.st_size) ||
        ::fstat(fd.get(), &after) != 0 || !same_file(state, after) ||
        ::fstat(directory.get(), &original_parent) != 0 || ::fstat(current_directory.get(), &current_parent) != 0 ||
        storage::identity(original_parent) != storage::identity(current_parent) ||
        ::fstatat(current_directory.get(), leaf.c_str(), &named, AT_SYMLINK_NOFOLLOW) != 0 || !same_file(state, named)) {
        fail();
    }
    if (size > 0 && buffer[size - 1] == '\n') { --size; if (size > 0 && buffer[size - 1] == '\r') { --size; } }
    const std::string_view secret(buffer.data(), size);
    if (secret.empty() || std::any_of(secret.begin(), secret.end(), [](unsigned char c) { return c < 32 || c == 127; })) { fail(); }
    return std::string(secret);
}
} // namespace dc24h::security
