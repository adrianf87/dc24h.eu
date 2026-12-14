#include "api_support.hpp"

#include <sys/socket.h>
#include <sys/un.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cctype>
#include <charconv>
#include <cstring>
#include <fstream>
#include <system_error>

namespace process_test {

ApiCredentials enable_api(const fs::path& ini, const fs::path& directory) {
    ApiCredentials credentials{directory / "admin.sock", random_token()};
    const auto token_file = directory / "admin.token";
    write_private_file(token_file, credentials.token + '\n');
    std::ofstream config(ini, std::ios::app);
    config << "\n[api]\nenabled=on\nsocket=" << credentials.endpoint.string()
           << "\ntoken_file=" << token_file.string() << '\n';
    config.close();
    require(config.good(), "Cannot configure fixture API");
    return credentials;
}

Fd connect_api(const fs::path& path) {
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    require(path.native().size() < sizeof(address.sun_path), "Fixture API socket path is too long");
    std::memcpy(address.sun_path, path.c_str(), path.native().size() + 1);
    Fd socket(::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
    const timeval timeout{3, 0};
    if (socket.get() < 0 ||
        ::setsockopt(socket.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0 ||
        ::setsockopt(socket.get(), SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) < 0 ||
        ::connect(socket.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) < 0) {
        throw std::system_error(errno, std::generic_category(), "Connect to fixture Unix API");
    }
    return socket;
}

std::string read_api_reply(const Fd& socket, std::size_t limit) {
    std::string response;
    std::array<char, 4096> buffer{};
    for (;;) {
        const auto count = ::recv(socket.get(), buffer.data(), buffer.size(), 0);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count == 0 || (count < 0 && errno == ECONNRESET)) {
            return response;
        }
        if (count < 0) {
            throw std::system_error(errno, std::generic_category(), "Read fixture Unix API");
        }
        response.append(buffer.data(), static_cast<std::size_t>(count));
        require(response.size() < limit, "Fixture API response exceeded its bound");
    }
}

std::string api_request_head(std::string_view method, std::string_view target, std::string_view token) {
    auto head = std::string(method) + " " + std::string(target) + " HTTP/1.1\r\nHost: local\r\n";
    if (!token.empty()) {
        head += "Authorization: Bearer " + std::string(token) + "\r\n";
    }
    return head;
}

ApiResponse parse_api_reply(std::string_view reply, std::string_view protocol) {
    const auto boundary = reply.find("\r\n\r\n");
    const auto status_line_end = reply.find("\r\n");
    require(boundary != reply.npos && status_line_end >= 13 && reply.starts_with(protocol) && reply[8] == ' ' &&
            reply[12] == ' ', "Invalid fixture API response");
    ApiResponse response{};
    const auto result = std::from_chars(reply.data() + 9, reply.data() + 12, response.status);
    require(result.ec == std::errc{} && result.ptr == reply.data() + 12, "Invalid fixture HTTP status");
    auto fields = reply.substr(status_line_end + 2, boundary - status_line_end);
    while (!fields.empty()) {
        const auto line_end = fields.find("\r\n");
        require(line_end != fields.npos, "Incomplete fixture HTTP header");
        const auto line = fields.substr(0, line_end);
        const auto colon = line.find(": ");
        require(colon != line.npos, "Invalid fixture HTTP header");
        auto key = std::string(line.substr(0, colon));
        std::transform(key.begin(), key.end(), key.begin(), [](unsigned char ch) {
            return static_cast<char>(std::tolower(ch));
        });
        response.headers.emplace(std::move(key), line.substr(colon + 2));
        fields.remove_prefix(line_end + 2);
    }
    response.body = reply.substr(boundary + 4);
    return response;
}

ApiResponse request_api(const fs::path& endpoint, std::string_view method, std::string_view target,
                        std::string_view token) {
    const auto socket = connect_api(endpoint);
    const auto request = api_request_head(method, target, token) + "\r\n";
    send_all(socket.get(), request);
    return parse_api_reply(read_api_reply(socket));
}

nlohmann::json fetch_status(const fs::path& endpoint, std::string_view token, std::string_view target) {
    const auto response = request_api(endpoint, "GET", target, token);
    require(response.status == 200, "Unexpected fixture API status " + std::to_string(response.status));
    return nlohmann::json::parse(response.body);
}

} // namespace process_test
