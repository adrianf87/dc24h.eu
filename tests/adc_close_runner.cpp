#include "dc24h/network/tcp_server.hpp"
#include "dc24h/core/server.hpp"
#include "dc24h/core/termination_signals.hpp"
#include "dc24h/logging/logger.hpp"

#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <signal.h>
#include <cerrno>
#include <iostream>
#include <string_view>
#include <thread>

// Executable-local fault fixture. Production still caps kept sockets.
// This runner forces a tiny send buffer and verifies that the production
// kernel timeout is independent of the application idle setting.
extern "C" int __real_accept4(int, sockaddr*, socklen_t*, int);
extern "C" int __real_setsockopt(int, int, int, const void*, socklen_t);
extern "C" ssize_t __real_send(int, const void*, size_t, int);
namespace {
bool fail_roster_write = false;
bool block_private_message = false;
// Wrapped send also serves the asynchronous logger. Keep the fault state with its writing thread.
thread_local bool blocked_message_logged = false;
thread_local int partial_roster_socket = -1;
}
extern "C" ssize_t __wrap_send(int fd, const void* data, size_t length, int flags) {
    if (fd == partial_roster_socket) {
        partial_roster_socket = -1;
        errno = EPIPE;
        return -1;
    }
    const std::string_view frame(static_cast<const char*>(data), length);
    if (block_private_message && frame.starts_with("DMSG ")) {
        if (!blocked_message_logged) {
            std::cerr << "Fixture blocked a private TCP message before its first byte\n";
            blocked_message_logged = true;
        }
        // The socket underlying this fault is still writable. Pace retries
        // until the ordinary session idle deadline initiates terminal close.
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
        errno = EAGAIN;
        return -1;
    }
    if (fail_roster_write) {
        if (frame.starts_with("BINF ") && frame.find(" NIWriteFailure") != frame.npos) {
            const auto sent = __real_send(fd, data, 5, flags);
            if (sent > 0) { partial_roster_socket = fd; }
            return sent;
        }
    }
    return __real_send(fd, data, length, flags);
}
extern "C" int __wrap_setsockopt(int fd, int level, int name, const void* value, socklen_t length) {
    if (level == SOL_SOCKET && name == SO_SNDBUF) {
        const int capacity = 1024;
        return __real_setsockopt(fd, level, name, &capacity, sizeof(capacity));
    }
    if (level == IPPROTO_TCP && name == TCP_USER_TIMEOUT &&
        (length != sizeof(unsigned int) || *static_cast<const unsigned int*>(value) != 120000u)) {
        errno = EINVAL;
        return -1;
    }
    return __real_setsockopt(fd, level, name, value, length);
}
extern "C" int __wrap_accept4(int fd, sockaddr* address, socklen_t* length, int flags) {
    const int client=__real_accept4(fd,address,length,flags);
    if (client>=0) {
        const int capacity=1024;
        (void)::setsockopt(client,SOL_SOCKET,SO_SNDBUF,&capacity,sizeof(capacity));
    }
    return client;
}
int main(int argc, char** argv) {
    try {
        const auto mode = argc == 4 ? std::string_view(argv[3]) : std::string_view{};
        const bool idle_off = mode == "--idle-off";
        fail_roster_write = mode == "--partial-write-failure";
        block_private_message = mode == "--block-private-message";
        if (argc != 3 && !idle_off && !fail_roster_write && !block_private_message) {
            throw std::invalid_argument("Expected TLS certificate/key and optional fixture mode");
        }
        ::signal(SIGPIPE,SIG_IGN);
        const dc24h::core::TerminationSignals signals;
        dc24h::logging::Options logs; logs.connections=true;
        dc24h::logging::Logger logger(logs);
        dc24h::network::Options options;
        options.listeners={{"127.0.0.1",0}};options.tls_listeners={{"127.0.0.1",0}};
        options.tls_certificate=argv[1];options.tls_private_key=argv[2];
        options.idle_timeout=std::chrono::seconds(idle_off ? 0 : 2);
        options.security.close_timeout=std::chrono::seconds(1);
        options.security.output_timeout=std::chrono::seconds(idle_off ? 3 : 30);
        if (idle_off) { options.security.partial_frame_timeout=std::chrono::seconds(1); }
        options.security.max_frames_per_second=100000;
        dc24h::network::TcpServer network(logger,options);
        dc24h::core::Server core(logger,&network);
        std::jthread termination([&](std::stop_token stop) {
            if (signals.wait(stop)) { core.request_stop(); }
        });
        core.run();
    } catch (const std::exception& error) { std::cerr << error.what() << '\n'; return 1; }
}
