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
    TerminalClient(const std::string& ncdc, const fs::path& folder, unsigned short columns = 140,
                   bool isolated_environment = false) {
        int master = -1;
        int slave = -1;
        const winsize window{30, columns, 0, 0};
        require(::openpty(&master, &slave, nullptr, nullptr, &window) == 0, "Cannot open ncdc pseudo-terminal");
        master_ = Fd(master);
        const Fd terminal(slave);
        std::array<char, 128> path{};
        require(::ttyname_r(slave, path.data(), path.size()) == 0, "Cannot find ncdc pseudo-terminal");
        terminal_path_ = path.data();
        require(::fcntl(master, F_SETFD, FD_CLOEXEC) == 0 && ::fcntl(slave, F_SETFD, FD_CLOEXEC) == 0,
                "Cannot configure ncdc pseudo-terminal");
        const auto flags = ::fcntl(master, F_GETFL);
        require(flags >= 0 && ::fcntl(master, F_SETFL, flags | O_NONBLOCK) == 0,
                "Cannot configure nonblocking ncdc terminal");
        std::vector<std::string> arguments{ncdc, "-c", folder.string(), "-n"};
        if (isolated_environment) {
            arguments.insert(arguments.begin(), {"/usr/bin/env", "-i", "HOME=" + folder.string(),
                              "PATH=/usr/bin:/bin", "TERM=xterm", "LC_ALL=C.UTF-8"});
        }
        child_ = std::make_unique<Child>(std::move(arguments),
                                         slave, slave, slave,
                                         std::vector<std::string>{"TERM=xterm", "LC_ALL=C.UTF-8"}, true);
        wait_text("welcome");
    }

    std::size_t mark() const { return screen_.size(); }
    const std::string& screen() const { return screen_; }
    void clear() { screen_.clear(); }
    bool running() { return !child_->poll(); }

    void command(const std::string& command) {
        input(command + '\r');
    }

    void input(std::string_view remaining) {
        const auto deadline = std::chrono::steady_clock::now() + 2s;
        while (!remaining.empty()) {
            const auto time = std::chrono::ceil<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
            require(time > 0ms, "ncdc pseudo-terminal write timed out");
            pollfd output{master_.get(), POLLOUT, 0};
            const auto ready = ::poll(&output, 1, static_cast<int>(time.count()));
            if (ready < 0 && errno == EINTR) {
                continue;
            }
            require(ready > 0 && (output.revents & POLLOUT) != 0, "ncdc pseudo-terminal is not writable");
            const auto sent = ::write(master_.get(), remaining.data(), remaining.size());
            if (sent < 0 && (errno == EINTR || errno == EAGAIN)) {
                continue;
            }
            require(sent > 0, "Cannot write to ncdc pseudo-terminal");
            remaining.remove_prefix(static_cast<std::size_t>(sent));
        }
    }

    void poll(std::chrono::milliseconds timeout = 30ms) {
        pollfd input{master_.get(), POLLIN, 0};
        const int ready = ::poll(&input, 1, static_cast<int>(timeout.count()));
        require(ready >= 0 || errno == EINTR, "Cannot poll ncdc pseudo-terminal");
        if (ready > 0 && (input.revents & POLLIN) != 0) {
            std::array<char, 8192> chunk{};
            const auto size = ::read(master_.get(), chunk.data(), chunk.size());
            require(size >= 0 || errno == EIO || errno == EINTR || errno == EAGAIN, "Cannot read ncdc pseudo-terminal");
            if (size > 0) {
                screen_.append(chunk.data(), static_cast<std::size_t>(size));
            }
        }
        require(screen_.size() < 4 * 1024 * 1024, "ncdc screen exceeded its bound");
    }

    void wait(const std::function<bool()>& condition, std::chrono::milliseconds timeout = 8s,
              std::string_view description = "ncdc did not reach its expected state") {
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        while (!condition()) {
            require(!child_->poll(), "ncdc exited before its expected state");
            require(std::chrono::steady_clock::now() < deadline, description);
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
        }, 8s, "ncdc did not display: " + std::string(marker));
    }

    void expect_text(std::string_view marker, std::size_t from = 0) {
        wait([&] { return screen_.find(marker, from) != screen_.npos; }, 6s,
             "ncdc did not display: " + std::string(marker));
    }

    void fill_output() const {
        const Fd terminal(::open(terminal_path_.c_str(), O_WRONLY | O_NONBLOCK | O_CLOEXEC | O_NOCTTY));
        require(terminal.get() >= 0, "Cannot open ncdc output for terminal-pressure fixture");
        const std::string filler(4096, '.');
        for (unsigned attempt = 0; attempt < 64; ++attempt) {
            if (::write(terminal.get(), filler.data(), filler.size()) < 0) {
                if (errno == EAGAIN) {
                    return;
                }
                require(errno == EINTR, "Cannot fill ncdc output");
            }
        }
        throw std::runtime_error("Could not saturate ncdc terminal output");
    }

    void quit() {
        command("/quit");
        const auto deadline = std::chrono::steady_clock::now() + 4s;
        while (running() && std::chrono::steady_clock::now() < deadline) {
            poll();
        }
        require(child_->wait(2s, "ncdc quit") == 0, "ncdc did not exit cleanly");
    }

private:
    Fd master_;
    std::unique_ptr<Child> child_;
    std::string screen_;
    fs::path terminal_path_;
};

} // namespace process_test
