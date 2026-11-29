#pragma once
// Isolated, real TCP hub process fixture with no Python subprocess adapter.
// Shared by process suites as they are genuinely converted into native C++.
#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <regex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace native_hub {
using clock = std::chrono::steady_clock;

inline void require(bool condition, std::string_view reason) {
    if (!condition) throw std::runtime_error(std::string(reason));
}

inline std::size_t count(std::string_view haystack, std::string_view needle) {
    std::size_t matched = 0, offset = 0;
    while ((offset = haystack.find(needle, offset)) != std::string_view::npos) {
        ++matched;
        offset += needle.size();
    }
    return matched;
}

class Socket {
    int fd_ = -1;
    std::string pending_;
public:
    explicit Socket(int fd) : fd_(fd) {
        require(fd >= 0, "Could not connect to isolated hub");
        timeval timeout{3, 0};
        require(::setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0,
                "Could not set read timeout");
        require(::setsockopt(fd_, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0,
                "Could not set write timeout");
    }
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;
    Socket(Socket&& other) noexcept : fd_(std::exchange(other.fd_, -1)),
        pending_(std::move(other.pending_)) {}
    Socket& operator=(Socket&& other) noexcept {
        if (this != &other) {
            close();
            fd_ = std::exchange(other.fd_, -1);
            pending_ = std::move(other.pending_);
        }
        return *this;
    }
    ~Socket() { close(); }
    void close() noexcept { if (fd_ >= 0) ::close(std::exchange(fd_, -1)); }
    int release() noexcept { return std::exchange(fd_, -1); }
    int native_handle() const noexcept { return fd_; }
    void shutdown_write() const {
        require(::shutdown(fd_, SHUT_WR) == 0, "Could not half-close ADC socket");
    }
    void send(std::string_view wire) const {
        while (!wire.empty()) {
            const ssize_t n = ::send(fd_, wire.data(), wire.size(), MSG_NOSIGNAL);
            require(n > 0, "ADC send failed");
            wire.remove_prefix(static_cast<std::size_t>(n));
        }
    }
    void line_send(std::string_view wire) const { send(wire); send("\n"); }
    std::string read_line() {
        while (true) {
            const auto end = pending_.find('\n');
            if (end != std::string::npos) {
                auto result = pending_.substr(0, end);
                pending_.erase(0, end + 1);
                return result;
            }
            char buffer[4096];
            const ssize_t size = ::recv(fd_, buffer, sizeof(buffer), 0);
            require(size > 0, "Hub closed before a complete ADC line");
            pending_.append(buffer, static_cast<std::size_t>(size));
            require(pending_.size() <= 256 * 1024, "Oversized hub reply");
        }
    }
    std::string drain() {
        std::string output = std::move(pending_);
        pending_.clear();
        char buffer[4096];
        while (true) {
            const ssize_t size = ::recv(fd_, buffer, sizeof(buffer), 0);
            if (size == 0 || (size < 0 && errno == ECONNRESET)) break;
            require(size > 0, "Hub did not close ADC transport");
            output.append(buffer, static_cast<std::size_t>(size));
            require(output.size() <= 1024 * 1024, "Excessive shutdown reply");
        }
        return output;
    }
};

class Process {
    pid_t pid_ = -1;
    int err_ = -1, out_ = -1;
    std::vector<unsigned short> ports_;
    std::string log_;

    void read_available(int timeout_ms) {
        pollfd item{err_, POLLIN | POLLHUP, 0};
        if (err_ < 0 || ::poll(&item, 1, timeout_ms) <= 0) return;
        char buffer[8192];
        const ssize_t n = ::read(err_, buffer, sizeof(buffer));
        if (n > 0) log_.append(buffer, static_cast<std::size_t>(n));
    }
public:
    explicit Process(const std::string& binary, std::vector<std::string> args = {"--listen", "127.0.0.1:0"},
                     std::size_t expected_listeners = 1) {
        int errors[2], output[2];
        if (::pipe(errors) != 0) throw std::runtime_error("Hub stderr pipe failed");
        if (::pipe(output) != 0) {
            ::close(errors[0]); ::close(errors[1]);
            throw std::runtime_error("Hub stdout pipe failed");
        }
        pid_ = ::fork();
        if (pid_ < 0) {
            ::close(errors[0]); ::close(errors[1]);
            ::close(output[0]); ::close(output[1]);
            throw std::runtime_error("Could not fork isolated hub");
        }
        if (pid_ == 0) {
            ::close(errors[0]); ::close(output[0]);
            ::dup2(errors[1], STDERR_FILENO);
            ::dup2(output[1], STDOUT_FILENO);
            ::close(errors[1]); ::close(output[1]);
            std::vector<std::string> command{binary};
            command.insert(command.end(), args.begin(), args.end());
            std::vector<char*> ptrs;
            for (auto& item : command) ptrs.push_back(item.data());
            ptrs.push_back(nullptr);
            ::execv(binary.c_str(), ptrs.data());
            _exit(127);
        }
        ::close(errors[1]); ::close(output[1]);
        err_ = errors[0]; out_ = output[0];
        try {
            const std::regex ready(R"(Network listening on (\[[^\]]+\]|[^ :]+):([0-9]+))");
            const auto deadline = clock::now() + std::chrono::seconds(5);
            while (clock::now() < deadline) {
                read_available(100);
                std::vector<unsigned short> found;
                for (std::sregex_iterator it(log_.begin(), log_.end(), ready), last; it != last; ++it)
                    found.push_back(static_cast<unsigned short>(std::stoi((*it)[2].str())));
                if (found.size() >= expected_listeners) {
                    ports_ = std::move(found);
                    return;
                }
                int status = 0;
                if (::waitpid(pid_, &status, WNOHANG) == pid_) {
                    pid_ = -1;
                    throw std::runtime_error("Isolated hub exited before opening a listener");
                }
            }
            throw std::runtime_error("Timed out waiting for isolated loopback listener");
        } catch (...) {
            cleanup();
            throw;
        }
    }
    Process(const Process&) = delete;
    Process& operator=(const Process&) = delete;
    ~Process() { cleanup(); }
    const std::string& log() const { return log_; }
    unsigned short tls_port() {
        const std::regex ready(R"(ADCS listening on (\[[^\]]+\]|[^ :]+):([0-9]+))");
        const auto deadline = clock::now() + std::chrono::seconds(5);
        std::smatch match;
        while (clock::now() < deadline) {
            if (std::regex_search(log_, match, ready))
                return static_cast<unsigned short>(std::stoi(match[2].str()));
            read_available(100);
        }
        throw std::runtime_error("Timed out waiting for isolated TLS listener");
    }
    Socket connect_port(unsigned short port) const {
        const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        require(fd >= 0, "Could not open ADC socket");
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (::connect(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
            ::close(fd);
            throw std::runtime_error("Could not reach isolated loopback listener");
        }
        return Socket(fd);
    }
    Socket connect(std::size_t index = 0) const {
        require(index < ports_.size(), "Missing hub listener");
        return connect_port(ports_[index]);
    }
    void stop(int sig = SIGTERM) {
        require(pid_ > 0, "Isolated hub already stopped");
        const auto started = clock::now();
        require(::kill(pid_, sig) == 0, "Could not signal isolated hub");
        int status = 0;
        while (clock::now() - started < std::chrono::seconds(3)) {
            read_available(20);
            const auto reaped = ::waitpid(pid_, &status, WNOHANG);
            if (reaped == pid_) {
                pid_ = -1;
                for (int pending = 0; pending < 32; ++pending) {
                    pollfd item{err_, POLLIN, 0};
                    if (::poll(&item, 1, 0) <= 0 || !(item.revents & POLLIN)) break;
                    read_available(0);
                }
                require(WIFEXITED(status) && WEXITSTATUS(status) == 0, "Hub exit status failure");
                pollfd stdout_check{out_, POLLIN, 0};
                require(::poll(&stdout_check, 1, 0) >= 0 && !(stdout_check.revents & POLLIN),
                        "Hub wrote unexpected output to stdout");
                require(clock::now() - started < std::chrono::seconds(2), "Hub shutdown too slow");
                require(count(log_, "Core stopped") == 1, "Missing final core shutdown");
                require(log_.find("Network stopped; all TCP sockets closed") != std::string::npos,
                        "Missing TCP cleanup marker");
                return;
            }
        }
        throw std::runtime_error("Hub failed to terminate within three seconds");
    }
    void cleanup() noexcept {
        if (pid_ > 0) {
            ::kill(pid_, SIGKILL);
            int status = 0;
            while (::waitpid(pid_, &status, 0) < 0 && errno == EINTR) {}
            pid_ = -1;
        }
        if (err_ >= 0) ::close(std::exchange(err_, -1));
        if (out_ >= 0) ::close(std::exchange(out_, -1));
    }
};
}  // namespace native_hub
