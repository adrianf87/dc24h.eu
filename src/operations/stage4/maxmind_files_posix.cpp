#include "maxmind_files.hpp"

#include "../private_files.hpp"

#include <cerrno>
#include <fcntl.h>
#include <unistd.h>

namespace dc24h::stage4::maxmind::files {
namespace fs = std::filesystem;

Descriptor spool(const fs::path& directory) {
    auto name = (directory / ".archive-XXXXXX").string();
    Descriptor file(::mkostemp(name.data(), O_CLOEXEC));
    if (!file || ::unlink(name.c_str()) != 0) { throw std::runtime_error("Cannot spool MaxMind data"); }
    return file;
}

Descriptor create_file(const fs::path& path) {
    Descriptor file(::open(path.c_str(), O_WRONLY | O_CLOEXEC | O_NOFOLLOW | O_CREAT | O_EXCL, 0600));
    if (!file) { throw std::runtime_error("Cannot create staged MaxMind file"); }
    return file;
}

void rewind(int file) {
    if (::lseek(file, 0, SEEK_SET) != 0) { throw std::runtime_error("Cannot rewind MaxMind archive"); }
}

void reset(int file) {
    if (::ftruncate(file, 0) != 0) { throw std::runtime_error("Cannot reset MaxMind download spool"); }
    rewind(file);
}

void sync_file(int file) {
    if (::fsync(file) != 0) { throw std::runtime_error("Cannot sync MaxMind file"); }
}

std::size_t read_block(int file, std::span<char> buffer) {
    for (;;) {
        const auto count = ::read(file, buffer.data(), buffer.size());
        if (count < 0 && errno == EINTR) { continue; }
        if (count < 0) { throw std::runtime_error("Cannot read MaxMind data"); }
        return static_cast<std::size_t>(count);
    }
}

void write_all(int file, std::string_view bytes) { operations::write_all(file, bytes); }

std::optional<Mapping> map_database(const fs::path& path, std::size_t limit) {
    Descriptor file(::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
    struct stat status{};
    if (!file || ::fstat(file.get(), &status) != 0 || !S_ISREG(status.st_mode) ||
        status.st_uid != ::geteuid() || (status.st_mode & 0077) || status.st_size <= 0 ||
        static_cast<std::uintmax_t>(status.st_size) > limit) { return {}; }
    auto mapped = "/proc/self/fd/" + std::to_string(file.get());
    return Mapping{std::move(file), std::move(mapped), static_cast<std::uintmax_t>(status.st_size)};
}

void retain_database(const fs::path& source, const fs::path& target) { fs::create_hard_link(source, target); }

bool private_directory(const fs::path& path) {
    struct stat status{};
    if (::lstat(path.c_str(), &status) != 0) {
        if (errno == ENOENT) { return false; }
        throw std::system_error(errno, std::generic_category(), "Cannot inspect MaxMind directory");
    }
    if (!S_ISDIR(status.st_mode) || status.st_uid != ::geteuid() || (status.st_mode & 0077) != 0) {
        throw std::runtime_error("Unsafe MaxMind directory");
    }
    return true;
}

bool create_directory(const fs::path& path) {
    if (::mkdir(path.c_str(), 0700) == 0) { return true; }
    if (errno != EEXIST || !private_directory(path)) { throw std::runtime_error("Cannot create MaxMind directory"); }
    return false;
}

void remove_generation(const fs::path& path) noexcept {
    std::error_code ignored;
    fs::remove_all(path, ignored);
}

void sync_directory(const fs::path& path) { operations::sync_directory(path); }

std::optional<std::string> read_private_file(const fs::path& path, std::size_t limit) {
    try { return operations::read_checked(path, limit, ::geteuid(), 0077); }
    catch (const std::system_error& error) {
        if (error.code() != std::errc::no_such_file_or_directory) { throw; }
        return {};
    }
}

void replace_private_file(const fs::path& path, std::string_view bytes) { operations::replace_private_file(path, bytes); }

std::optional<std::string> read_current(const fs::path& root) {
    std::error_code error;
    const auto name = fs::read_symlink(root / "current", error);
    if (error == std::errc::no_such_file_or_directory) { return {}; }
    if (error) { throw std::system_error(error, "Cannot read MaxMind generation"); }
    return name.string();
}

void write_current(const fs::path& root, const fs::path& generation) {
    const auto pending = root / ".current";
    fs::remove(pending);
    fs::create_symlink(generation.filename(), pending);
    try { fs::rename(pending, root / "current"); }
    catch (...) {
        std::error_code ignored;
        fs::remove(pending, ignored);
        throw;
    }
}

std::string random_hex(std::size_t length) { return operations::random_hex(length); }
} // namespace dc24h::stage4::maxmind::files
