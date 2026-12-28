#include "web_setup.hpp"
#include "web_form.hpp"

#include "upgrade.hpp"

#include "dc24h/storage/file.hpp"

#include <openssl/crypto.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <optional>
#include <poll.h>
#include <set>
#include <stdexcept>
#include <sys/socket.h>
#include <sys/un.h>
#include <utility>

#include <nlohmann/json.hpp>

namespace dc24h::installer {
namespace {
namespace fs = std::filesystem;
using storage::FileDescriptor;
using nlohmann::json;
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

constexpr std::size_t body_limit = 16 * 1024;
constexpr std::size_t header_limit = 16 * 1024;
constexpr std::size_t control_limit = 128 * 1024;
constexpr auto json_type = "application/json; charset=utf-8";
constexpr auto invalid_format = "Nieprawidłowy rozmiar lub format formularza.";
constexpr auto invalid_form = "Nieprawidłowy formularz.";

struct InvalidRequest {};

bool ready(int descriptor, Clock::time_point deadline) {
    pollfd input{descriptor, POLLIN, 0};
    while (Clock::now() < deadline) {
        const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now());
        const auto result = ::poll(&input, 1, static_cast<int>(remaining.count()));
        if (result >= 0) {
            return result > 0;
        }
        if (errno != EINTR) {
            return false;
        }
    }
    return false;
}

class Control {
public:
    bool buffered() const { return buffer_.find('\n') != std::string::npos; }

    std::optional<json> read() {
        while (!buffered()) {
            std::array<char, 4096> chunk{};
            const auto count = ::read(STDIN_FILENO, chunk.data(), chunk.size());
            if (count < 0 && errno == EINTR) {
                continue;
            }
            if (count <= 0) {
                return std::nullopt;
            }
            buffer_.append(chunk.data(), static_cast<std::size_t>(count));
            if (buffer_.size() > control_limit) {
                throw std::invalid_argument("Installer control message too large");
            }
        }
        const auto end = buffer_.find('\n');
        auto result = json::parse(std::string_view(buffer_).substr(0, end));
        buffer_.erase(0, end + 1);
        return std::optional<json>(std::in_place, std::move(result));
    }

    void send(const json& message) const {
        std::cout << message.dump() << std::endl;
        if (!std::cout) {
            throw std::runtime_error("Installer control stream closed");
        }
    }

private:
    std::string buffer_;
};

std::string asset(const fs::path& directory, const char* name) {
    const auto path = directory / name;
    if (fs::file_size(path) > 1024 * 1024) {
        throw std::invalid_argument("Installer asset too large");
    }
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        throw std::runtime_error("Cannot read installer asset");
    }
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

FileDescriptor listen_socket(const std::string& path) {
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    if (path.empty() || path.size() >= sizeof(address.sun_path) || path.find('\0') != path.npos) {
        throw std::invalid_argument("Invalid installer socket path");
    }
    std::copy(path.begin(), path.end(), address.sun_path);
    FileDescriptor socket(::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
    if (!socket || ::bind(socket.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0 ||
        ::listen(socket.get(), 8) != 0) {
        throw std::system_error(errno, std::generic_category(), "Cannot listen on installer socket");
    }
    return socket;
}

std::string_view trim(std::string_view text) {
    const auto first = text.find_first_not_of(" \t");
    if (first == text.npos) {
        return {};
    }
    return text.substr(first, text.find_last_not_of(" \t") - first + 1);
}

std::string lowercase(std::string_view name) {
    std::string result(name);
    std::ranges::transform(result, result.begin(), [](char c) {
        return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
    });
    return result;
}

struct Request {
    std::string method;
    std::string path;
    std::map<std::string, std::string, std::less<>> headers;

    std::string_view header(std::string_view name) const {
        const auto found = headers.find(name);
        return found == headers.end() ? std::string_view{} : found->second;
    }
};

Request parse_headers(std::string_view text) {
    const auto line_end = text.find("\r\n");
    const auto line = text.substr(0, line_end);
    const auto first = line.find(' ');
    const auto last = line.rfind(' ');
    if (first == line.npos || first == last || first == 0 || last == first + 1 ||
        (line.substr(last + 1) != "HTTP/1.1" && line.substr(last + 1) != "HTTP/1.0")) {
        throw InvalidRequest{};
    }
    Request result{std::string(line.substr(0, first)), std::string(line.substr(first + 1, last - first - 1)), {}};
    if (line_end == text.npos) {
        return result;
    }
    text.remove_prefix(line_end + 2);
    while (!text.empty()) {
        const auto end = text.find("\r\n");
        const auto header = text.substr(0, end);
        const auto colon = header.find(':');
        const auto name = lowercase(header.substr(0, colon));
        if (colon == header.npos || name.empty() || name.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-") != name.npos ||
            result.headers.size() >= 64) {
            throw InvalidRequest{};
        }
        const auto value = trim(header.substr(colon + 1));
        if (std::ranges::any_of(value, [](unsigned char c) { return c < 32 || c == 127; }) ||
            !result.headers.emplace(name, value).second) {
            throw InvalidRequest{};
        }
        if (end == text.npos) {
            break;
        }
        text.remove_prefix(end + 2);
    }
    return result;
}

class Connection {
public:
    explicit Connection(int descriptor) : fd_(descriptor), deadline_(Clock::now() + 5s) {}

    Request request() {
        for (;;) {
            const auto end = buffer_.find("\r\n\r\n");
            if (end != buffer_.npos && end <= header_limit) {
                auto result = parse_headers(std::string_view(buffer_).substr(0, end));
                buffer_.erase(0, end + 4);
                return result;
            }
            if (buffer_.size() > header_limit || !receive()) {
                throw InvalidRequest{};
            }
        }
    }

    json form(std::size_t length) {
        while (buffer_.size() < length && receive()) {}
        if (buffer_.size() != length) {
            throw InvalidRequest{};
        }
        std::vector<std::set<std::string>> keys;
        const auto check = [&](int depth, json::parse_event_t event, json& value) {
            if (depth > 32) {
                throw InvalidRequest{};
            }
            if (event == json::parse_event_t::object_start) {
                keys.emplace_back();
            } else if (event == json::parse_event_t::object_end) {
                keys.pop_back();
            } else if (event == json::parse_event_t::key && !keys.back().insert(value.get<std::string>()).second) {
                throw InvalidRequest{};
            }
            return true;
        };
        return json::parse(buffer_, check);
    }

    bool reply(int status, std::string_view reason, std::string_view data, std::string_view type) const {
        std::string response = "HTTP/1.0 " + std::to_string(status) + " " + std::string(reason) +
            "\r\nContent-Type: " + std::string(type) + "\r\nContent-Length: " + std::to_string(data.size()) +
            "\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n"
            "Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
            "base-uri 'none'; form-action 'self'; frame-ancestors 'none'\r\nConnection: close\r\n\r\n";
        response += data;
        auto remaining = std::string_view(response);
        while (!remaining.empty()) {
            const auto count = ::send(fd_, remaining.data(), remaining.size(), MSG_NOSIGNAL);
            if (count < 0 && errno == EINTR) {
                continue;
            }
            if (count <= 0) {
                return false;
            }
            remaining.remove_prefix(static_cast<std::size_t>(count));
        }
        return true;
    }

    bool reply(int status, std::string_view reason, const json& data) const {
        return reply(status, reason, data.dump(), json_type);
    }

private:
    bool receive() {
        if (!ready(fd_, deadline_)) {
            return false;
        }
        std::array<char, 4096> chunk{};
        const auto count = ::recv(fd_, chunk.data(), chunk.size(), MSG_DONTWAIT);
        if (count <= 0) {
            return false;
        }
        buffer_.append(chunk.data(), static_cast<std::size_t>(count));
        return true;
    }

    int fd_;
    Clock::time_point deadline_;
    std::string buffer_;
};

class Setup {
public:
    Setup(const json& configuration, Control& control)
        : socket_(listen_socket(configuration.at("socket").get<std::string>())),
          token_(configuration.at("token").get<std::string>()), options_(configuration.at("options")),
          form_context_(configuration.at("form_context")),
          control_(control) {
        const fs::path directory(configuration.at("assets").get<std::string>());
        assets_.emplace("/", Asset{asset(directory, "index.html"), "text/html; charset=utf-8"});
        assets_.emplace("/setup.css", Asset{asset(directory, "setup.css"), "text/css; charset=utf-8"});
        assets_.emplace("/setup.js", Asset{asset(directory, "setup.js"), "text/javascript; charset=utf-8"});
        if (token_.empty()) {
            throw std::invalid_argument("Missing installer token");
        }
    }

    void run() {
        control_.send({{"bound", true}});
        const auto first = control_.read();
        if (!first) {
            return;
        }
        origin_ = first->at("origin").get<std::string>();
        const auto scheme = options_.value("scheme", "https");
        if ((scheme != "https" && scheme != "http") || !origin_.starts_with(scheme + "://")) {
            throw std::invalid_argument("Installer origin must match the selected HTTP or HTTPS mode");
        }

        for (;;) {
            std::array<pollfd, 2> inputs{{{STDIN_FILENO, POLLIN, 0}, {socket_.get(), POLLIN, 0}}};
            if (!control_.buffered() && ::poll(inputs.data(), inputs.size(), -1) < 0) {
                if (errno == EINTR) {
                    continue;
                }
                throw std::system_error(errno, std::generic_category(), "Cannot poll installer socket");
            }
            if (control_.buffered() || inputs[0].revents) {
                const auto message = control_.read();
                if (!message) {
                    return;
                }
                status_ = message->at("status");
            }
            if (inputs[1].revents & POLLIN) {
                const FileDescriptor client(::accept4(socket_.get(), nullptr, nullptr, SOCK_CLOEXEC));
                if (client) {
                    const timeval timeout{5, 0};
                    if (::setsockopt(client.get(), SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0) {
                        serve(client.get());
                    }
                }
            }
        }
    }

private:
    struct Asset {
        std::string data;
        const char* type;
    };

    bool authorized(const Request& request) const {
        const auto supplied = request.header("x-dc24h-setup-token");
        return supplied.size() == token_.size() && CRYPTO_memcmp(supplied.data(), token_.data(), token_.size()) == 0;
    }

    void serve(int descriptor) {
        Connection connection(descriptor);
        try {
            const auto request = connection.request();
            if (request.method == "GET") {
                get(connection, request);
            } else if (request.method == "POST" && request.path == "/install") {
                install(connection, request);
            } else {
                connection.reply(404, "Not Found", {{"error", "Nie znaleziono strony."}});
            }
        } catch (const InvalidRequest&) {
            connection.reply(400, "Bad Request", {{"error", invalid_format}});
        }
    }

    void get(const Connection& connection, const Request& request) {
        if (const auto found = assets_.find(request.path); found != assets_.end()) {
            connection.reply(200, "OK", found->second.data, found->second.type);
        } else if (request.path == "/options") {
            connection.reply(200, "OK", options_);
        } else if (request.path == "/status") {
            if (!authorized(request)) {
                connection.reply(403, "Forbidden", {{"error", "Sprawdź kod instalatora z terminala."}});
                return;
            }
            if (connection.reply(200, "OK", status_) &&
                (status_.at("state") == "done" || status_.at("state") == "failed")) {
                control_.send({{"result_read", true}});
            }
        } else {
            connection.reply(404, "Not Found", {{"error", "Nie znaleziono strony."}});
        }
    }

    void install(Connection& connection, const Request& request) {
        if (request.header("origin") != origin_ || !authorized(request)) {
            connection.reply(403, "Forbidden", {{"error", "Sprawdź adres i kod instalatora z terminala."}});
            return;
        }
        if (status_.at("state") != "ready") {
            connection.reply(409, "Conflict", {{"error", "Instalator przyjął już formularz."}});
            return;
        }
        const auto header = request.header("content-length");
        if (header.empty() || header.size() > 5 || request.headers.contains("transfer-encoding") ||
            request.header("content-type") != "application/json") {
            throw InvalidRequest{};
        }
        std::size_t length{};
        const auto end = header.data() + header.size();
        const auto [last, parse_error] = std::from_chars(header.data(), end, length);
        if (last != end || parse_error != std::errc{} || length == 0 || length > body_limit) {
            throw InvalidRequest{};
        }
        json form;
        try {
            form = web_form(form_context_, connection.form(length));
        } catch (const upgrade::Error& error) {
            connection.reply(400, "Bad Request", {{"error", error.what()}});
            return;
        } catch (const InvalidRequest&) {
            connection.reply(400, "Bad Request", {{"error", invalid_form}});
            return;
        } catch (const json::exception&) {
            connection.reply(400, "Bad Request", {{"error", invalid_form}});
            return;
        }
        status_ = {{"state", "running"}, {"message", "Sprawdzanie ustawień instalacji"}};
        connection.reply(202, "Accepted", status_);
        control_.send({{"form", std::move(form)}});
    }

    FileDescriptor socket_;
    std::string token_;
    json options_;
    json form_context_;
    Control& control_;
    std::map<std::string, Asset, std::less<>> assets_;
    std::string origin_;
    json status_{{"state", "ready"}};
};
} // namespace

int web_setup() {
    try {
        Control control;
        const auto configuration = control.read();
        if (!configuration) {
            return 1;
        }
        Setup(*configuration, control).run();
        return 0;
    } catch (const std::exception&) {
        std::cerr << "Cannot start or continue the WebAdmin setup service\n";
        return 1;
    }
}
} // namespace dc24h::installer
