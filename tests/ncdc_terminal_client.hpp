#pragma once

#include "process_test_support.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cctype>
#include <fcntl.h>
#include <functional>
#include <poll.h>
#include <pty.h>
#include <unistd.h>

namespace process_test {

class TerminalClient {
public:
    TerminalClient(const std::string& ncdc, const fs::path& folder) {
        int master = -1;
        int slave = -1;
        const winsize window{30, 140, 0, 0};
        require(::openpty(&master, &slave, nullptr, nullptr, &window) == 0, "Cannot open ncdc pseudo-terminal");
        master_ = Fd(master);
        const Fd terminal(slave);
        require(::fcntl(master, F_SETFD, FD_CLOEXEC) == 0 && ::fcntl(slave, F_SETFD, FD_CLOEXEC) == 0,
                "Cannot configure ncdc pseudo-terminal");
        child_ = std::make_unique<Child>(std::vector<std::string>{ncdc, "-c", folder.string(), "-n"},
                                         slave, slave, slave,
                                         std::vector<std::string>{"TERM=xterm", "LC_ALL=C.UTF-8"}, true);
        wait_text("welcome");
    }

    std::size_t mark() const { return screen_.size(); }

    void command(const std::string& command) {
        const auto line = command + '\r';
        std::string_view remaining(line);
        while (!remaining.empty()) {
            const auto sent = ::write(master_.get(), remaining.data(), remaining.size());
            if (sent < 0 && errno == EINTR) {
                continue;
            }
            require(sent > 0, "Cannot write to ncdc pseudo-terminal");
            remaining.remove_prefix(static_cast<std::size_t>(sent));
        }
    }

    void poll() {
        pollfd input{master_.get(), POLLIN, 0};
        const int ready = ::poll(&input, 1, 30);
        require(ready >= 0 || errno == EINTR, "Cannot poll ncdc pseudo-terminal");
        if (ready > 0 && (input.revents & POLLIN) != 0) {
            std::array<char, 8192> chunk{};
            const auto size = ::read(master_.get(), chunk.data(), chunk.size());
            require(size >= 0 || errno == EIO || errno == EINTR, "Cannot read ncdc pseudo-terminal");
            if (size > 0) {
                screen_.append(chunk.data(), static_cast<std::size_t>(size));
            }
        }
        require(screen_.size() < 4 * 1024 * 1024, "ncdc screen exceeded its bound");
    }

    void wait(const std::function<bool()>& condition) {
        const auto deadline = std::chrono::steady_clock::now() + 8s;
        while (!condition()) {
            require(!child_->poll(), "ncdc exited before its expected state");
            require(std::chrono::steady_clock::now() < deadline, "ncdc did not reach its expected state");
            // Terminal output may contain passwords typed into the fixture.
            poll();
        }
    }

    void wait_text(std::string_view marker, std::size_t from = 0) {
        wait([&] {
            auto text = screen_.substr(from);
            std::ranges::transform(text, text.begin(), [](unsigned char ch) {
                return static_cast<char>(std::tolower(ch));
            });
            return text.find(marker) != text.npos;
        });
    }

    void quit() {
        command("/quit");
        require(child_->wait(3s, "ncdc quit") == 0, "ncdc did not exit cleanly");
    }

private:
    Fd master_;
    std::unique_ptr<Child> child_;
    std::string screen_;
};

} // namespace process_test
