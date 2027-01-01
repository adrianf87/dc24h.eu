#include "database_fault_proxy.hpp"

#include <array>
#include <cerrno>
#include <cstring>
#include <exception>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>

namespace process_test {
namespace {

sockaddr_un unix_address(const fs::path& path) {
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    require(path.native().size() < sizeof(address.sun_path), "Database fault socket path too long");
    std::memcpy(address.sun_path, path.c_str(), path.native().size() + 1);
    return address;
}

Fd unix_socket() {
    Fd fd(::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
    require(fd.get() >= 0, "Cannot create local database fault socket");
    return fd;
}

std::string_view mode(DatabaseFault fault) {
    switch (fault) {
        case DatabaseFault::handshake: return "handshake";
        case DatabaseFault::session_setup: return "session_setup";
        case DatabaseFault::write: return "write";
        case DatabaseFault::commit_ack: return "commit_ack";
    }
    throw std::logic_error("Unknown database fault");
}

bool ready(pollfd* descriptors, nfds_t length, int timeout) {
    const auto result = ::poll(descriptors, length, timeout);
    require(result >= 0 || errno == EINTR, "Cannot poll database fault socket");
    return result > 0;
}

void bound_io(const Fd& fd) {
    const timeval window{5, 0};
    require(::setsockopt(fd.get(), SOL_SOCKET, SO_RCVTIMEO, &window, sizeof(window)) == 0 &&
            ::setsockopt(fd.get(), SOL_SOCKET, SO_SNDTIMEO, &window, sizeof(window)) == 0,
            "Cannot bound database fault socket I/O");
}

bool proxy(std::stop_token stop, const Fd& listener, const fs::path& upstream, DatabaseFault fault) {
    pollfd accepting{listener.get(), POLLIN, 0};
    const auto deadline = std::chrono::steady_clock::now() + 10s;
    while (!ready(&accepting, 1, 50)) {
        if (stop.stop_requested()) {
            return false;
        }
        require(std::chrono::steady_clock::now() < deadline, "Database fault client never connected");
    }
    const Fd client(::accept4(listener.get(), nullptr, nullptr, SOCK_CLOEXEC));
    require(client.get() >= 0, "Cannot accept database fault client");
    if (fault == DatabaseFault::handshake) {
        while (!stop.stop_requested()) {
            std::this_thread::sleep_for(20ms);
        }
        return true;
    }

    auto backend = unix_socket();
    bound_io(backend);
    bound_io(client);
    const auto address = unix_address(upstream);
    require(::connect(backend.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0,
            "Cannot connect to disposable MariaDB");
    std::array<pollfd, 2> watched{{{client.get(), POLLIN, 0}, {backend.get(), POLLIN, 0}}};
    std::string pending;
    std::string acknowledgement;
    bool drop_ack = false;
    bool stalled_write = false;
    while (!stop.stop_requested()) {
        if (!ready(watched.data(), watched.size(), 50)) {
            continue;
        }
        for (auto& source : watched) {
            if (source.fd < 0 || source.revents == 0) {
                continue;
            }
            std::array<char, 65536> buffer{};
            const auto count = ::recv(source.fd, buffer.data(), buffer.size(), 0);
            if (count < 0 && errno == EINTR) {
                continue;
            }
            require(count >= 0, "Database fault socket read failed");
            if (count == 0) {
                return stalled_write;
            }
            const std::string_view chunk(buffer.data(), static_cast<std::size_t>(count));
            if (source.fd == backend.get()) {
                if (drop_ack) {
                    acknowledgement.append(chunk);
                    if (acknowledgement.size() >= 5) {
                        require(acknowledgement[4] == '\0', "Backend did not acknowledge database command");
                        if (fault == DatabaseFault::session_setup) {
                            while (!stop.stop_requested()) { std::this_thread::sleep_for(20ms); }
                        }
                        return true;
                    }
                } else {
                    send_all(client.get(), chunk);
                }
                continue;
            }

            pending.append(chunk);
            while (pending.size() >= 5) {
                const auto* header = reinterpret_cast<const unsigned char*>(pending.data());
                const std::size_t length = 4U + header[0] + (static_cast<unsigned>(header[1]) << 8U) +
                                           (static_cast<unsigned>(header[2]) << 16U);
                if (fault == DatabaseFault::write && header[3] == 0 && header[4] == 0x17) {
                    stalled_write = true;
                    source.fd = -1;
                    pending.clear();
                    break;
                }
                if (pending.size() < length) {
                    break;
                }
                const auto packet = std::string_view(pending).substr(0, length);
                send_all(backend.get(), packet);
                if (fault == DatabaseFault::commit_ack && packet.substr(3) == std::string_view("\x00\x03" "COMMIT", 8)) {
                    drop_ack = true;
                } else if (fault == DatabaseFault::session_setup &&
                           packet.substr(3) == std::string_view("\x00\x03" "SET autocommit=1", 18)) {
                    drop_ack = true;
                }
                pending.erase(0, length);
            }
        }
    }
    return stalled_write;
}
} // namespace

CapturedCommand database_fault_command(const Arguments& command, const fs::path& folder,
                                       const fs::path& database_socket, DatabaseFault fault) {
    const auto name = std::string(mode(fault));
    const auto endpoint = folder / (name + ".sock");
    const auto address = unix_address(endpoint);
    const auto listener = unix_socket();
    require(::bind(listener.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0 &&
            ::listen(listener.get(), 1) == 0, "Cannot listen on private fault socket");
    const CommandStreams output;
    Child child(command, output.in.get(), output.out.get(), output.err.get());
    bool triggered = false;
    std::exception_ptr failure;
    std::jthread worker([&](std::stop_token stop) {
        try {
            triggered = proxy(stop, listener, database_socket, fault);
        } catch (...) {
            failure = std::current_exception();
        }
    });
    const auto result = output.wait(child, 20s);
    worker.request_stop();
    worker.join();
    if (failure) {
        std::rethrow_exception(failure);
    }
    require(triggered, "Database fault was not exercised");
    fs::remove(endpoint);
    return result;
}

CapturedCommand database_fault_case(const fs::path& test, const fs::path& folder, const fs::path& database_socket,
                                    const fs::path& password, DatabaseFault fault, const Arguments& extra) {
    const auto name = std::string(mode(fault));
    const auto endpoint = folder / (name + ".sock");
    const auto result = database_fault_command(append({test.string(), endpoint.string(), password.string(), name}, extra),
                                               folder, database_socket, fault);
    result.expect(0);
    return result;
}
} // namespace process_test
