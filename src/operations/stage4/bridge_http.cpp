#include "bridge_http.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <curl/curl.h>
#include <memory>
#include <poll.h>
#include <sys/socket.h>

namespace dc24h::stage4::http {
namespace {
using namespace std::chrono_literals;

void wait_socket(int fd, short events, Clock::time_point deadline) {
    pollfd ready{fd, events, 0};
    for (;;) {
        const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now());
        if (remaining <= 0ms) {
            break;
        }
        const auto polled = ::poll(&ready, 1, static_cast<int>(remaining.count()));
        if (polled > 0) {
            return;
        }
        if (polled < 0 && errno != EINTR) {
            break;
        }
    }
    throw std::runtime_error("Bridge I/O unavailable");
}

std::size_t receive(int fd, std::span<char> buffer, Clock::time_point deadline) {
    for (;;) {
        wait_socket(fd, POLLIN, deadline);
        const auto received = ::recv(fd, buffer.data(), buffer.size(), MSG_DONTWAIT);
        if (received >= 0) {
            return static_cast<std::size_t>(received);
        }
        if (errno != EAGAIN && errno != EINTR) {
            throw std::runtime_error("Bridge read failed");
        }
    }
}

std::string_view strip(std::string_view value) {
    const auto first = value.find_first_not_of(" \t");
    return first == value.npos ? std::string_view{} : value.substr(first, value.find_last_not_of(" \t") - first + 1);
}

bool printable(unsigned char c) { return c >= 32 && c <= 126; }

Request parse(std::string_view head) {
    Request request;
    const auto newline = head.find("\r\n");
    const auto line = head.substr(0, newline);
    const auto first = line.find(' ');
    const auto last = line.rfind(' ');
    if (first == line.npos || first == last || first == 0 || last <= first + 1 || line.size() > 1024 ||
        (line.substr(last + 1) != "HTTP/1.1" && line.substr(last + 1) != "HTTP/1.0") ||
        !std::ranges::all_of(line, printable)) {
        throw std::runtime_error("Invalid bridge request line");
    }
    request.method = line.substr(0, first);
    request.target = line.substr(first + 1, last - first - 1);
    auto cursor = newline == head.npos ? head.size() : newline + 2;
    while (cursor < head.size()) {
        const auto end = head.find("\r\n", cursor);
        const auto header = head.substr(cursor, end == head.npos ? end : end - cursor);
        cursor = end == head.npos ? head.size() : end + 2;
        const auto colon = header.find(':');
        std::string name(header.substr(0, colon));
        const auto value = strip(colon == header.npos ? std::string_view{} : header.substr(colon + 1));
        if (colon == header.npos || name.empty() || request.headers.size() >= 32 ||
            name.find_first_not_of("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-") != name.npos ||
            !std::ranges::all_of(value, printable)) {
            throw std::runtime_error("Invalid bridge header");
        }
        std::ranges::transform(name, name.begin(), [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
        if (!request.headers.emplace(name, value).second || name == "transfer-encoding" ||
            name == "expect" || name == "upgrade") {
            throw std::runtime_error("Invalid bridge header framing");
        }
    }
    return request;
}

struct Buffer {
    std::string content;
    std::size_t limit;
};

std::size_t collect(char* data, std::size_t size, std::size_t count, void* context) noexcept {
    auto& output = *static_cast<Buffer*>(context);
    const auto bytes = size * count;
    if (bytes > output.limit - output.content.size()) {
        return 0;
    }
    try {
        output.content.append(data, bytes);
        return bytes;
    } catch (...) {
        return 0;
    }
}

class CurlHeaders {
public:
    ~CurlHeaders() { curl_slist_free_all(values); }

    void add(const std::string& header) {
        auto* next = curl_slist_append(values, header.c_str());
        if (!next) {
            throw std::runtime_error("Cannot initialize upstream headers");
        }
        values = next;
    }

    curl_slist* values = nullptr;
};
} // namespace

void initialize_curl() {
    static const auto initialized = curl_global_init(CURL_GLOBAL_DEFAULT);
    if (initialized != CURLE_OK) {
        throw std::runtime_error("Cannot initialize Stage IV HTTP");
    }
}

std::string_view Request::header(const char* name) const {
    const auto found = headers.find(name);
    return found == headers.end() ? std::string_view{} : found->second;
}

Request Input::request() {
    const auto deadline = Clock::now() + 5s;
    std::array<char, 4096> block{};
    for (;;) {
        const auto bytes = receive(socket_, block, deadline);
        if (!bytes) {
            throw std::runtime_error("Missing bridge request");
        }
        buffered_.append(block.data(), bytes);
        const auto end = buffered_.find("\r\n\r\n");
        if (end != buffered_.npos && end <= 8192) {
            offset_ = end + 4;
            return parse(std::string_view(buffered_).substr(0, end));
        }
        if (buffered_.size() > 8195) {
            throw std::runtime_error("Oversized bridge header");
        }
    }
}

std::size_t Input::read(std::span<char> buffer, Clock::time_point deadline) {
    const auto available = std::min(buffer.size(), buffered_.size() - offset_);
    if (available != 0) {
        std::copy_n(buffered_.data() + offset_, available, buffer.data());
        offset_ += available;
        return available;
    }
    return receive(socket_, buffer, std::min(deadline, Clock::now() + 5s));
}

std::string Input::body(std::size_t bytes) {
    if (buffered_.size() - offset_ > bytes) {
        throw std::runtime_error("Trailing bridge request data");
    }
    std::string value(bytes, '\0');
    const auto deadline = Clock::now() + 5s;
    for (std::size_t received = 0; received < bytes;) {
        const auto count = read(std::span(value).subspan(received), deadline);
        if (!count) {
            throw std::runtime_error("Truncated bridge request");
        }
        received += count;
    }
    return value;
}

Response upstream(const std::filesystem::path& socket, std::string_view method, std::string_view path,
                  const std::string& token, const Headers& grants, std::string_view body,
                  std::chrono::seconds timeout, std::size_t limit) {
    initialize_curl();
    const std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> client(curl_easy_init(), curl_easy_cleanup);
    if (!client) {
        throw std::runtime_error("Cannot open Unix HTTP");
    }
    CurlHeaders headers;
    headers.add("Authorization: Bearer " + token);
    headers.add("Connection: close");
    headers.add("Accept: application/json");
    for (const auto& [name, value] : grants) {
        headers.add(name + ": " + value);
    }
    if (method == "POST") {
        headers.add("Content-Type: application/x-www-form-urlencoded");
        curl_easy_setopt(client.get(), CURLOPT_POSTFIELDS, body.empty() ? "" : body.data());
        curl_easy_setopt(client.get(), CURLOPT_POSTFIELDSIZE, static_cast<long>(body.size()));
    }
    const auto address = "http://localhost" + std::string(path);
    Buffer output{{}, limit};
    curl_easy_setopt(client.get(), CURLOPT_URL, address.c_str());
    curl_easy_setopt(client.get(), CURLOPT_UNIX_SOCKET_PATH, socket.c_str());
    curl_easy_setopt(client.get(), CURLOPT_NOPROXY, "*");
    curl_easy_setopt(client.get(), CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(client.get(), CURLOPT_HTTPHEADER, headers.values);
    curl_easy_setopt(client.get(), CURLOPT_TIMEOUT, static_cast<long>(timeout.count()));
    curl_easy_setopt(client.get(), CURLOPT_WRITEFUNCTION, collect);
    curl_easy_setopt(client.get(), CURLOPT_WRITEDATA, &output);
    if (curl_easy_perform(client.get()) != CURLE_OK) {
        throw std::runtime_error("Unix HTTP unavailable");
    }
    long status = 0;
    char* content_type = nullptr;
    curl_easy_getinfo(client.get(), CURLINFO_RESPONSE_CODE, &status);
    curl_easy_getinfo(client.get(), CURLINFO_CONTENT_TYPE, &content_type);
    auto mime = content_type ? std::string(content_type) : std::string{};
    std::ranges::transform(mime, mime.begin(), [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    return {static_cast<unsigned>(status), std::move(output.content), std::move(mime)};
}

void reply(int socket, unsigned status, std::string_view body) {
    const auto head = "HTTP/1.0 " + std::to_string(status) + " Status\r\nContent-Type: application/json\r\n"
        "Cache-Control: no-store\r\nConnection: close\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n";
    const auto deadline = Clock::now() + 5s;
    for (auto bytes : {std::string_view(head), body}) {
        while (!bytes.empty()) {
            wait_socket(socket, POLLOUT, deadline);
            const auto sent = ::send(socket, bytes.data(), bytes.size(), MSG_NOSIGNAL | MSG_DONTWAIT);
            if (sent > 0) {
                bytes.remove_prefix(static_cast<std::size_t>(sent));
            } else if (sent == 0 || (errno != EINTR && errno != EAGAIN)) {
                return;
            }
        }
    }
}
} // namespace dc24h::stage4::http
