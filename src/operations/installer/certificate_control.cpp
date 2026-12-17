#include "certificates.hpp"

#include "dc24h/storage/file.hpp"

#include <array>
#include <charconv>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>

namespace dc24h::installer {
namespace {
using storage::FileDescriptor;
using nlohmann::json;
using Clock = std::chrono::steady_clock;

constexpr auto endpoint = "/run/dc24h-service/certificates.sock";
constexpr auto pid_file = "/run/dc24h-service/account-admin.pid";

bool allowed_client(int connection, uid_t uid) {
    ucred peer{};
    socklen_t size = sizeof(peer);
    if (::getsockopt(connection, SOL_SOCKET, SO_PEERCRED, &peer, &size) != 0 ||
        size != sizeof(peer) || peer.uid != uid || peer.pid <= 0) {
        return false;
    }
    const FileDescriptor file(::open(pid_file, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
    struct stat status{};
    std::array<char, 32> bytes{};
    if (!file || ::fstat(file.get(), &status) != 0 || !S_ISREG(status.st_mode) ||
        status.st_uid != 0 || (status.st_mode & 0077) != 0 ||
        status.st_size <= 0 || status.st_size >= static_cast<off_t>(bytes.size())) {
        return false;
    }
    const auto count = ::read(file.get(), bytes.data(), bytes.size());
    if (count != status.st_size) {
        return false;
    }
    std::string_view value(bytes.data(), static_cast<std::size_t>(count));
    if (value.ends_with('\n')) {
        value.remove_suffix(1);
    }
    pid_t pid{};
    const auto parsed = std::from_chars(value.data(), value.data() + value.size(), pid);
    return parsed.ec == std::errc{} && parsed.ptr == value.data() + value.size() && pid == peer.pid;
}

std::string read_request(int connection) {
    std::array<char, 512> bytes{};
    std::size_t used = 0;
    const auto deadline = Clock::now() + std::chrono::seconds(1);
    while (used < bytes.size()) {
        const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now()).count();
        if (remaining <= 0) {
            break;
        }
        pollfd waiting{connection, POLLIN, 0};
        const auto readiness = ::poll(&waiting, 1, static_cast<int>(remaining));
        if (readiness < 0 && errno == EINTR) {
            continue;
        }
        if (readiness <= 0) {
            break;
        }
        const auto count = ::recv(connection, bytes.data() + used, bytes.size() - used, MSG_DONTWAIT);
        if (count == 0) {
            return {bytes.data(), used};
        }
        if (count < 0) {
            if (errno == EINTR || errno == EAGAIN) {
                continue;
            }
            break;
        }
        used += static_cast<std::size_t>(count);
    }
    return {};
}

json request(const CertificateStore& store, int connection, uid_t uid) {
    if (!allowed_client(connection, uid)) {
        return {{"error", "forbidden"}};
    }
    const auto data = read_request(connection);
    if (data == "status\n") {
        return store.status();
    }
    if (!data.starts_with("select ") || !data.ends_with('\n')) {
        return {{"error", "invalid_input"}};
    }
    std::string_view input(data);
    input.remove_prefix(std::string_view("select ").size());
    input.remove_suffix(1);
    if (input.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 /._-") != input.npos) {
        return {{"error", "invalid_input"}};
    }
    const auto target_end = input.find(' ');
    const auto target = input.substr(0, target_end);
    if ((target != "hub" && target != "webadmin") || target_end == input.npos) {
        return {{"error", "invalid_input"}};
    }
    input.remove_prefix(target_end + 1);
    const auto mode_end = input.find(' ');
    const auto source = mode_end == input.npos ? std::string_view{} : input.substr(mode_end + 1);
    return store.select_configured(target, input.substr(0, mode_end), source);
}

void reply(int connection, std::string_view data) {
    const timeval timeout{1, 0};
    if (::setsockopt(connection, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0) {
        return;
    }
    while (!data.empty()) {
        const auto count = ::send(connection, data.data(), data.size(), MSG_NOSIGNAL);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return;
        }
        data.remove_prefix(static_cast<std::size_t>(count));
    }
}
} // namespace

void serve_certificates(const CertificateStore& store, uid_t uid, gid_t gid) {
    const FileDescriptor listener(::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::strcpy(address.sun_path, endpoint);
    if (!listener || ::bind(listener.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0 ||
        ::chown(endpoint, 0, gid) != 0 || ::chmod(endpoint, 0660) != 0 || ::listen(listener.get(), 4) != 0) {
        throw CertificateError("Cannot start certificate control socket");
    }
    for (;;) {
        const FileDescriptor connection(::accept4(listener.get(), nullptr, nullptr, SOCK_CLOEXEC));
        if (!connection) {
            if (errno == EINTR || errno == ECONNABORTED) {
                continue;
            }
            throw CertificateError("Cannot accept certificate control connection");
        }
        try {
            reply(connection.get(), request(store, connection.get(), uid).dump(-1, ' ', true) + '\n');
        } catch (const std::exception&) {
            reply(connection.get(), "{\"error\":\"unavailable\"}\n");
        }
    }
}

} // namespace dc24h::installer
