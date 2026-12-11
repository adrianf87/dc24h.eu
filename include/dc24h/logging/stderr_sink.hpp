#pragma once

#include <unistd.h>
#include <string_view>

namespace dc24h::logging {

// Best-effort stderr delivery. A regular file is attempted by a worker so
// the caller can return even if the kernel blocks its write.
void write_diagnostic_to_stderr(std::string_view line) noexcept;

// stderr can be a pipe, a terminal, a systemd journal socket or a file.
class StderrSink final {
public:
    explicit StderrSink(bool allow_regular_file = true, int source = STDERR_FILENO) noexcept;
    ~StderrSink();
    StderrSink(const StderrSink&) = delete;
    StderrSink& operator=(const StderrSink&) = delete;

    [[nodiscard]] int fd() const noexcept { return fd_; }
    [[nodiscard]] bool is_socket() const noexcept { return socket_; }
    void write_best_effort(std::string_view bytes) const noexcept;

private:
    int fd_{-1};
    bool owned_{};
    bool socket_{};
};

} // namespace dc24h::logging
