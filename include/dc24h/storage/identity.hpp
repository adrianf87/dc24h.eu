#pragma once

#ifdef _WIN32
#include <cstdint>
#else
#include <sys/types.h>
#endif

namespace dc24h::storage {
struct FileIdentity {
#ifdef _WIN32
    std::uint64_t device;
    std::uint64_t inode;
#else
    dev_t device;
    ino_t inode;
#endif
    bool operator==(const FileIdentity&) const = default;
};
} // namespace dc24h::storage
