#include "unix_listener.hpp"
#include "dc24h/security/secret_file.hpp"

#include <fcntl.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/un.h>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <stdexcept>

namespace dc24h::api {
namespace {
using storage::FileDescriptor;
using storage::FileIdentity;
using storage::identity;

constexpr auto anchor = "listener";
constexpr auto retired = "retired";

bool private_directory(const FileDescriptor& fd) {
    struct stat status{};
    return fd && ::fstat(fd.get(), &status) == 0 && S_ISDIR(status.st_mode) &&
        status.st_uid == ::geteuid() && (status.st_mode & 0077) == 0;
}

std::string descriptor_path(const FileDescriptor& fd) {
    return "/proc/self/fd/" + std::to_string(fd.get());
}

sockaddr_un address_of(const std::string& path) {
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    if (path.size() >= sizeof(address.sun_path)) { throw std::runtime_error("Invalid local API settings"); }
    std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
    return address;
}

bool missing(int directory, const char* name) {
    struct stat status{};
    return ::fstatat(directory, name, &status, AT_SYMLINK_NOFOLLOW) < 0 && errno == ENOENT;
}

bool remove_if_owned(int directory, const char* name, FileIdentity expected) {
    struct stat status{};
    if (::fstatat(directory, name, &status, AT_SYMLINK_NOFOLLOW) < 0) { return errno == ENOENT; }
    return identity(status) != expected || ::unlinkat(directory, name, 0) == 0 || errno == ENOENT;
}

[[noreturn]] void busy() {
    throw std::runtime_error("API socket path already exists or is inaccessible");
}
} // namespace

bool UnixListener::remove_socket(FileIdentity expected) noexcept {
    // The persistent, private state directory is locked throughout this operation.
    // Move the public name before checking and deleting its inode in that directory.
    if (!remove_if_owned(state_.get(), retired, expected)) { return false; }
    struct stat named{};
    if (::fstatat(directory_.get(), leaf_.c_str(), &named, AT_SYMLINK_NOFOLLOW) == 0) {
        if (identity(named) == expected) {
            if (::renameat2(directory_.get(), leaf_.c_str(), state_.get(), retired, RENAME_NOREPLACE) < 0) {
                if (errno != ENOENT) { return false; }
            } else {
                struct stat moved{};
                if (::fstatat(state_.get(), retired, &moved, AT_SYMLINK_NOFOLLOW) < 0 || identity(moved) != expected) {
                    // Preserve a concurrent replacement even if the public name is occupied again.
                    (void)::renameat2(state_.get(), retired, directory_.get(), leaf_.c_str(), RENAME_NOREPLACE);
                    return false;
                }
                if (!remove_if_owned(state_.get(), retired, expected)) { return false; }
            }
        }
    } else if (errno != ENOENT) {
        return false;
    }
    return remove_if_owned(state_.get(), anchor, expected);
}

void UnixListener::close() noexcept {
    listener_ = FileDescriptor{};
    if (identity_) { (void)remove_socket(*identity_); }
    identity_.reset();
    inode_ = FileDescriptor{};
    state_ = FileDescriptor{};
    directory_ = FileDescriptor{};
}

void UnixListener::open(const std::string& socket_path, int backlog) {
    try {
        const auto path = std::filesystem::path(socket_path);
        try { directory_ = security::open_trusted_directory(path.parent_path()); }
        catch (const std::exception&) {
            throw std::runtime_error("API socket requires a private owner-controlled directory");
        }
        if (!private_directory(directory_)) {
            throw std::runtime_error("API socket requires a private owner-controlled directory");
        }
        leaf_ = path.filename().string();
        const auto state_name = "." + leaf_ + ".dc24h";
        const bool created = ::mkdirat(directory_.get(), state_name.c_str(), 0700) == 0;
        if (!created && errno != EEXIST) { busy(); }
        const FileDescriptor state_pin(::openat(directory_.get(), state_name.c_str(), O_PATH | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC));
        if (!private_directory(state_pin)) { busy(); }
        const auto state_path = descriptor_path(state_pin);
        if (created && ::chmod(state_path.c_str(), 0700) != 0) { busy(); }
        state_ = FileDescriptor(::open(state_path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
        if (!state_ || ::flock(state_.get(), LOCK_EX | LOCK_NB) != 0) { busy(); }
        const auto address = address_of(descriptor_path(state_) + "/" + anchor);
        constexpr int pin_flags = O_PATH | O_NOFOLLOW | O_CLOEXEC;
        constexpr int listener_flags = SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC;
        const FileDescriptor saved(::openat(state_.get(), anchor, pin_flags));
        if (saved) {
            struct stat previous{};
            if (::fstat(saved.get(), &previous) != 0 || !S_ISSOCK(previous.st_mode) || previous.st_uid != ::geteuid()) { busy(); }
            const FileDescriptor probe(::socket(AF_UNIX, listener_flags, 0));
            if (!probe || ::connect(probe.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0 ||
                errno != ECONNREFUSED || !remove_socket(identity(previous))) { busy(); }
        } else if (errno != ENOENT) {
            busy();
        }
        if (!missing(directory_.get(), leaf_.c_str()) || !missing(state_.get(), retired)) { busy(); }

        listener_ = FileDescriptor(::socket(AF_UNIX, listener_flags, 0));
        if (!listener_) { throw std::runtime_error("Cannot create local API socket"); }
        if (::bind(listener_.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) {
            throw std::runtime_error("Cannot bind local API socket");
        }
        inode_ = FileDescriptor(::openat(state_.get(), anchor, pin_flags));
        struct stat own{};
        if (!inode_ || ::fstat(inode_.get(), &own) != 0 || !S_ISSOCK(own.st_mode) || own.st_uid != ::geteuid()) {
            throw std::runtime_error("Cannot inspect local API socket");
        }
        identity_ = identity(own);
        const auto pinned = descriptor_path(inode_);
        if (::chmod(pinned.c_str(), 0600) != 0 || ::listen(listener_.get(), backlog) != 0) {
            throw std::runtime_error("Cannot listen on local API socket");
        }
        // The extra link proves ownership after SIGKILL and prevents inode reuse.
        // Publish the pinned inode without replacing anything at the configured name.
        if (::linkat(AT_FDCWD, pinned.c_str(), directory_.get(), leaf_.c_str(), AT_SYMLINK_FOLLOW) != 0) { busy(); }
    } catch (...) {
        close();
        throw;
    }
}
} // namespace dc24h::api
