#pragma once

#include <cerrno>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

namespace dc24h::storage {
class FileDescriptor {
public:
    explicit FileDescriptor(int fd = -1) noexcept : fd_(fd) {}
    ~FileDescriptor() { if (fd_ >= 0) { (void)::close(fd_); } }
    FileDescriptor(const FileDescriptor&) = delete;
    FileDescriptor& operator=(const FileDescriptor&) = delete;
    FileDescriptor(FileDescriptor&& other) noexcept : fd_(std::exchange(other.fd_, -1)) {}
    FileDescriptor& operator=(FileDescriptor&& other) noexcept {
        if (this != &other) {
            if (fd_ >= 0) { (void)::close(fd_); }
            fd_ = other.release();
        }
        return *this;
    }

    [[nodiscard]] int get() const noexcept { return fd_; }
    [[nodiscard]] int release() noexcept { return std::exchange(fd_, -1); }
    [[nodiscard]] explicit operator bool() const noexcept { return fd_ >= 0; }

private:
    int fd_;
};

// For newly created files. Positional writes leave the offset at zero for a reader.
inline void write_new_file(const FileDescriptor& file, std::string_view bytes) {
    off_t offset = 0;
    while (!bytes.empty()) {
        const auto count = ::pwrite(file.get(), bytes.data(), bytes.size(), offset);
        if (count < 0) {
            if (errno == EINTR) { continue; }
            throw std::system_error(errno, std::generic_category(), "Cannot write local file");
        }
        if (count == 0) { throw std::runtime_error("Incomplete local file write"); }
        offset += count;
        bytes.remove_prefix(static_cast<std::size_t>(count));
    }
}

struct FileIdentity {
    dev_t device;
    ino_t inode;
    bool operator==(const FileIdentity&) const = default;
};

inline FileIdentity identity(const struct stat& status) noexcept {
    return {status.st_dev, status.st_ino};
}
} // namespace dc24h::storage
