#pragma once

#include "apache_https_fixture.hpp"

#include <poll.h>
#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cctype>
#include <mutex>
#include <sstream>
#include <thread>
#include <utility>

namespace process_test {

struct UpstreamRequest {
    std::string method;
    std::string path;
    HttpHeaders headers;
    std::string body;
};

class ApacheBackend {
public:
    explicit ApacheBackend(std::string payload, bool private_cache = false)
        : payload_(std::move(payload)), private_cache_(private_cache), listener_(reserve_apache_port()) {
        require(::listen(listener_.get(), 8) == 0, "Cannot listen on the proxy fixture");
    }

    unsigned port() const { return socket_port(listener_); }

    void start() {
        worker_ = std::jthread([this](std::stop_token stopped) {
            try {
                while (!stopped.stop_requested()) {
                    pollfd ready{listener_.get(), POLLIN, 0};
                    const auto status = ::poll(&ready, 1, 100);
                    if (status < 0 && errno == EINTR) {
                        continue;
                    }
                    require(status >= 0, "Upstream poll failed");
                    if (status > 0) {
                        serve();
                    }
                }
            } catch (const std::exception& exception) {
                const std::lock_guard lock(mutex_);
                failure_ = exception.what();
            }
        });
    }

    std::vector<UpstreamRequest> since(std::size_t offset) const {
        const std::lock_guard lock(mutex_);
        require(failure_.empty(), failure_);
        return {seen_.begin() + static_cast<std::ptrdiff_t>(offset), seen_.end()};
    }

    std::size_t count() const {
        const std::lock_guard lock(mutex_);
        require(failure_.empty(), failure_);
        return seen_.size();
    }

private:
    void serve() {
        const Fd peer(::accept4(listener_.get(), nullptr, nullptr, SOCK_CLOEXEC));
        require(peer.get() >= 0, "Cannot accept upstream connection");
        const timeval timeout{3, 0};
        require(::setsockopt(peer.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0 &&
                ::setsockopt(peer.get(), SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0,
                "Cannot set upstream socket timeouts");
        std::string wire;
        const auto receive = [&] {
            std::array<char, 4096> bytes{};
            const auto count = ::recv(peer.get(), bytes.data(), bytes.size(), 0);
            require(count > 0, "Incomplete fixture upstream request");
            wire.append(bytes.data(), static_cast<std::size_t>(count));
            require(wire.size() <= 65536, "Fixture upstream request exceeded its bound");
        };
        auto header_end = wire.find("\r\n\r\n");
        while (header_end == wire.npos) {
            receive();
            header_end = wire.find("\r\n\r\n");
        }
        UpstreamRequest request;
        std::istringstream input(wire.substr(0, header_end));
        std::string line;
        std::getline(input, line);
        std::istringstream first_line(line);
        require(static_cast<bool>(first_line >> request.method >> request.path), "Invalid fixture upstream request line");
        while (std::getline(input, line)) {
            const auto colon = line.find(':');
            require(colon != line.npos, "Invalid fixture upstream header");
            auto name = line.substr(0, colon);
            std::transform(name.begin(), name.end(), name.begin(), [](unsigned char ch) {
                return static_cast<char>(std::tolower(ch));
            });
            const auto first = line.find_first_not_of(" \t", colon + 1);
            const auto last = line.find_last_not_of("\r \t");
            request.headers[name] = first == line.npos || first > last ? "" : line.substr(first, last - first + 1);
        }
        const auto body_start = header_end + 4;
        const auto length = request.headers.contains("content-length")
            ? std::stoul(request.headers.at("content-length")) : 0UL;
        while (wire.size() - body_start < length) {
            receive();
        }
        request.body = wire.substr(body_start, length);
        {
            const std::lock_guard lock(mutex_);
            seen_.push_back(std::move(request));
        }
        std::string response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n";
        if (private_cache_) {
            response += "Cache-Control: private\r\n";
        }
        response += "Connection: close\r\nContent-Length: " + std::to_string(payload_.size()) + "\r\n\r\n" + payload_;
        send_all(peer.get(), response);
    }

    std::string payload_;
    bool private_cache_;
    Fd listener_;
    mutable std::mutex mutex_;
    std::vector<UpstreamRequest> seen_;
    std::string failure_;
    std::jthread worker_;
};

} // namespace process_test
