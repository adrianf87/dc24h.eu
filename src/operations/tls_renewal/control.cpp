#include "files.hpp"

#include <array>
#include <charconv>
#include <fstream>
#include <poll.h>
#include <regex>
#include <sys/socket.h>

namespace dc24h::tls_renewal {
namespace {
using Clock = std::chrono::steady_clock;

bool ready(int socket, short events, Clock::time_point deadline) {
    pollfd peer{socket, events, 0};
    for (;;) {
        const auto wait = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now());
        if (wait.count() <= 0) {
            return false;
        }
        const auto result = ::poll(&peer, 1, static_cast<int>(wait.count()));
        if (result >= 0 || errno != EINTR) {
            return result > 0;
        }
    }
}
} // namespace

bool allowed_peer(int socket, uid_t user) {
    ucred credentials{};
    socklen_t size = sizeof(credentials);
    if (!user || ::getsockopt(socket, SOL_SOCKET, SO_PEERCRED, &credentials, &size) != 0 ||
        size != sizeof(credentials) || credentials.uid != user || credentials.pid < 2) {
        return false;
    }
    try {
        const auto pid = std::to_string(credentials.pid);
        if (read_file("/run/dc24h-service/account-admin.pid", 32, true) != pid + '\n') {
            return false;
        }
        std::ifstream groups("/proc/" + pid + "/cgroup");
        for (std::string group; std::getline(groups, group);) {
            if (group == std::string("0::/system.slice/") + hub_service) {
                return true;
            }
        }
    } catch (const std::exception&) {}
    return false;
}

void serve(int socket, const Renewal& renewal, const std::function<bool(int)>& authorize) {
    if (!authorize(socket)) {
        return;
    }
    std::array<char, 64> buffer{};
    const auto deadline = Clock::now() + std::chrono::seconds(2);
    std::size_t length = 0;
    while (length < buffer.size() && ready(socket, POLLIN, deadline)) {
        const auto got = ::recv(socket, buffer.data() + length, buffer.size() - length, MSG_DONTWAIT);
        if (got < 0 && (errno == EINTR || errno == EAGAIN)) {
            continue;
        }
        if (got != 0) {
            if (got < 0) {
                return;
            }
            length += static_cast<std::size_t>(got);
            continue;
        }
        const std::string_view line(buffer.data(), length);
        static const std::regex syntax(R"((status|check|enable|disable) ([1-9][0-9]{0,18})\n)");
        std::match_results<std::string_view::const_iterator> match;
        if (!std::regex_match(line.begin(), line.end(), match, syntax)) {
            return;
        }
        std::int64_t actor = 0;
        if (std::from_chars(match[2].first, match[2].second, actor).ec != std::errc{}) {
            return;
        }
        const auto response = renewal.control(match[1].str(), actor).dump(-1, ' ', true) + '\n';
        auto bytes = std::string_view(response);
        const auto until = Clock::now() + std::chrono::seconds(2);
        while (!bytes.empty() && ready(socket, POLLOUT, until)) {
            const auto sent = ::send(socket, bytes.data(), bytes.size(), MSG_DONTWAIT | MSG_NOSIGNAL);
            if (sent > 0) {
                bytes.remove_prefix(static_cast<std::size_t>(sent));
            } else if (sent == 0 || (errno != EAGAIN && errno != EINTR)) {
                return;
            }
        }
        return;
    }
}

} // namespace dc24h::tls_renewal
