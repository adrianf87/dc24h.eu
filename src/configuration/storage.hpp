#pragma once

#include "internal.hpp"

namespace dc24h::configuration::detail {

struct OwnedFd {
    int fd{-1};
    explicit OwnedFd(int value) noexcept : fd(value) {}
    ~OwnedFd() { if (fd >= 0) { (void)::close(fd); } }
    OwnedFd(const OwnedFd&) = delete;
    OwnedFd& operator=(const OwnedFd&) = delete;
};

struct FileBytes { std::string text; struct stat state{}; };

class LockedConfig final {
public:
    explicit LockedConfig(const std::string& filename);
    [[nodiscard]] FileBytes primary() const;
    [[nodiscard]] FileBytes backup() const;
    void check_primary(const struct stat& expected) const;
    void persist_backup(std::string_view bytes) const;
    void persist_undo(std::string_view bytes) const;
    void persist_primary(std::string_view bytes, const struct stat& expected) const;
private:
    std::string leaf_;
    OwnedFd directory_;
    OwnedFd lock_;

    [[nodiscard]] FileBytes load(const std::string& name, bool secret) const;
    void persist(const std::string& name, std::string_view bytes, mode_t mode,
                 const struct stat* expected = nullptr) const;
};

} // namespace dc24h::configuration::detail
