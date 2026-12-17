#include "private_files.hpp"

#include "dc24h/storage/file.hpp"

#include <cerrno>
#include <fcntl.h>
#include <openssl/rand.h>

namespace dc24h::operations {
namespace fs = std::filesystem;
using storage::FileDescriptor;

namespace {
void require_system(bool result, const char* message) {
    if (!result) {
        throw std::system_error(errno, std::generic_category(), message);
    }
}
} // namespace

std::string random_hex(std::size_t bytes) {
    std::string buffer(bytes, '\0');
    if (RAND_bytes(reinterpret_cast<unsigned char*>(buffer.data()), static_cast<int>(bytes)) != 1) {
        throw std::runtime_error("Cannot generate a private identifier");
    }
    std::string hex;
    hex.reserve(bytes * 2);
    constexpr std::string_view digits = "0123456789abcdef";
    for (const unsigned char value : buffer) {
        hex += digits[value >> 4U];
        hex += digits[value & 15U];
    }
    return hex;
}

void sync_directory(const fs::path& path) {
    const FileDescriptor directory(::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW));
    require_system(static_cast<bool>(directory), "Cannot open directory");
    require_system(::fsync(directory.get()) == 0, "Cannot sync directory");
}

void write_all(int fd, std::string_view bytes) {
    while (!bytes.empty()) {
        const auto count = ::write(fd, bytes.data(), bytes.size());
        if (count < 0 && errno == EINTR) {
            continue;
        }
        require_system(count >= 0, "Cannot write file");
        if (count == 0) {
            throw std::runtime_error("Incomplete file write");
        }
        bytes.remove_prefix(static_cast<std::size_t>(count));
    }
}

std::string read_checked(const fs::path& path, std::size_t maximum, uid_t owner, mode_t forbidden,
                         std::optional<gid_t> group) {
    const FileDescriptor file(::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
    require_system(static_cast<bool>(file), "Cannot open private file");
    struct stat status{};
    require_system(::fstat(file.get(), &status) == 0, "Cannot inspect private file");
    if (!S_ISREG(status.st_mode) || status.st_nlink != 1 || status.st_uid != owner || (status.st_mode & forbidden) ||
        (group && (status.st_gid != *group || (status.st_mode & 07777) != 0640)) ||
        status.st_size <= 0 || static_cast<std::uintmax_t>(status.st_size) > maximum) {
        throw std::runtime_error("Unsafe private file");
    }
    std::string content(static_cast<std::size_t>(status.st_size) + 1, '\0');
    std::size_t size = 0;
    while (size < content.size()) {
        const auto count = ::read(file.get(), content.data() + size, content.size() - size);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        require_system(count >= 0, "Cannot read private file");
        if (count == 0) {
            break;
        }
        size += static_cast<std::size_t>(count);
    }
    if (size != static_cast<std::size_t>(status.st_size)) {
        throw std::runtime_error("Private file changed during read");
    }
    content.resize(size);
    return content;
}

void replace_private_file(const fs::path& path, std::string_view bytes, mode_t mode, std::optional<gid_t> group) {
    auto temporary = (path.parent_path() / ".dc24h-XXXXXX").string();
    const FileDescriptor file(::mkostemp(temporary.data(), O_CLOEXEC));
    require_system(static_cast<bool>(file), "Cannot create private file");
    try {
        if (group) {
            require_system(::fchown(file.get(), 0, *group) == 0, "Cannot set private file group");
        }
        require_system(::fchmod(file.get(), mode) == 0, "Cannot set private file permissions");
        write_all(file.get(), bytes);
        require_system(::fsync(file.get()) == 0, "Cannot sync private file");
        fs::rename(temporary, path);
        sync_directory(path.parent_path());
    } catch (...) {
        (void)::unlink(temporary.c_str());
        throw;
    }
}

} // namespace dc24h::operations
