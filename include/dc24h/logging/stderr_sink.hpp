#pragma once

#include <cstddef>
#include <string_view>

namespace dc24h::logging {

// stderr can be a pipe, a terminal, a systemd journal socket or a file.
class StderrSink final {
public:
    explicit StderrSink(bool allow_regular_file = true) noexcept;
    ~StderrSink();
    StderrSink(const StderrSink&) = delete;
    StderrSink& operator=(const StderrSink&) = delete;

    [[nodiscard]] int fd() const noexcept { return fd_; }
    [[nodiscard]] std::ptrdiff_t write(std::string_view bytes) const noexcept;

private:
    int fd_{-1};
    bool owned_{};
    bool socket_{};
};

} // namespace dc24h::logging
