#pragma once

#include "dc24h/storage/file.hpp"

#include <optional>
#include <string>

namespace dc24h::api {
class UnixListener {
public:
    ~UnixListener() { close(); }
    void open(const std::string& path, int backlog);
    void close() noexcept;
    [[nodiscard]] int fd() const noexcept { return listener_.get(); }

private:
    [[nodiscard]] bool remove_socket(storage::FileIdentity identity) noexcept;
    storage::FileDescriptor directory_;
    storage::FileDescriptor state_;
    storage::FileDescriptor listener_;
    storage::FileDescriptor inode_;
    std::optional<storage::FileIdentity> identity_;
    std::string leaf_;
};
} // namespace dc24h::api
