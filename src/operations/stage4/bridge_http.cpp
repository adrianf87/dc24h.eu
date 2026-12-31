#include "bridge_http.hpp"
#include "../http_media_type.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <curl/curl.h>
#include <memory>
#include <openssl/crypto.h>
#include <poll.h>
#include <sys/socket.h>
#include <utility>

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

struct UpstreamRead {
    CURL* client;
    std::size_t limit;
    Response response{0, {}};
    std::size_t header_bytes = 0;
    bool media_seen = false;
    bool media_valid = false;
    bool headers_complete = false;
};

std::size_t receive_header(char* data, std::size_t size, std::size_t count, void* context) noexcept {
    auto& read = *static_cast<UpstreamRead*>(context);
    const auto bytes = size * count;
    constexpr std::size_t max_header_bytes = 32 * 1024;
    if (bytes > max_header_bytes - read.header_bytes) { return 0; }
    read.header_bytes += bytes;
    auto line = std::string_view(data, bytes);
    if (line.ends_with('\n')) { line.remove_suffix(1); }
    if (line.ends_with('\r')) { line.remove_suffix(1); }
    if (line.starts_with("HTTP/")) {
        if (read.headers_complete) { return 0; }
        read.media_seen = read.media_valid = false;
    } else if (line.empty()) {
        long status = 0;
        if (curl_easy_getinfo(read.client, CURLINFO_RESPONSE_CODE, &status) != CURLE_OK) { return 0; }
        if (status < 100 || status == 101) { return 0; }
        if (status >= 200) {
            if (!read.media_valid) { return 0; }
            read.response.status = static_cast<unsigned>(status);
            read.headers_complete = true;
        }
    } else {
        const auto colon = line.find(':');
        if (line.front() == ' ' || line.front() == '\t' || colon == line.npos) { return 0; }
        const auto name = line.substr(0, colon);
        if (name.empty() || name.find_first_of(" \t") != name.npos) { return 0; }
        if (operations::same_http_token(name, "content-type")) {
            if (read.headers_complete) { return 0; }
            read.media_valid = !read.media_seen && operations::utf8_media_type(line.substr(colon + 1), "application/json");
            read.media_seen = true;
        }
    }
    return bytes;
}

std::size_t collect(char* data, std::size_t size, std::size_t count, void* context) noexcept {
    auto& read = *static_cast<UpstreamRead*>(context);
    auto& body = read.response.body;
    const auto bytes = size * count;
    if (!read.headers_complete || bytes > read.limit - body.size()) {
        return 0;
    }
    try {
        body.append(data, bytes);
        return bytes;
    } catch (...) {
        return 0;
    }
}

class CurlHeaders {
public:
    ~CurlHeaders() {
        for (auto* item = values; item; item = item->next) {
            OPENSSL_cleanse(item->data, std::strlen(item->data));
        }
        curl_slist_free_all(values);
    }

    void add(std::string&& header) {
        auto* next = curl_slist_append(values, header.c_str());
        // The list keeps its own copy of this temporary header.
        OPENSSL_cleanse(header.data(), header.size());
        if (!next) {
            throw std::runtime_error("Cannot initialize upstream headers");
        }
        values = next;
    }

    curl_slist* values = nullptr;
};

void set_option(CURL* handle, CURLoption option, auto value) {
    if (curl_easy_setopt(handle, option, value) != CURLE_OK) {
        throw std::runtime_error("Cannot configure Unix HTTP");
    }
}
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

Response::Response(unsigned code, std::string text) : status(code), body(std::move(text)) {}

Response::~Response() { OPENSSL_cleanse(body.data(), body.size()); }

Response::Response(Response&& other) noexcept : status(other.status) { body.swap(other.body); }

Response& Response::operator=(Response&& other) noexcept {
    std::swap(status, other.status);
    body.swap(other.body);
    return *this;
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
    CurlHeaders headers;
    UpstreamRead output{nullptr, limit};
    const std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> client(curl_easy_init(), curl_easy_cleanup);
    if (!client || socket.empty()) {
        throw std::runtime_error("Cannot open Unix HTTP");
    }
    auto* handle = client.get();
    output.client = handle;
    headers.add("Authorization: Bearer " + token);
    headers.add("Connection: close");
    headers.add("Accept: application/json");
    for (const auto& [name, value] : grants) {
        headers.add(name + ": " + value);
    }
    if (method == "POST") {
        headers.add("Content-Type: application/x-www-form-urlencoded");
        set_option(handle, CURLOPT_POSTFIELDS, body.empty() ? "" : body.data());
        set_option(handle, CURLOPT_POSTFIELDSIZE, static_cast<long>(body.size()));
    }
    const auto address = "http://localhost" + std::string(path);
    // Keep a single allocation for the bounded private response.
    output.response.body.reserve(limit);
    set_option(handle, CURLOPT_URL, address.c_str());
    set_option(handle, CURLOPT_UNIX_SOCKET_PATH, socket.c_str());
    set_option(handle, CURLOPT_PROXY, "");
    set_option(handle, CURLOPT_NOSIGNAL, 1L);
    set_option(handle, CURLOPT_HTTPHEADER, headers.values);
    set_option(handle, CURLOPT_TIMEOUT, static_cast<long>(timeout.count()));
    set_option(handle, CURLOPT_MAXFILESIZE_LARGE, static_cast<curl_off_t>(limit));
    set_option(handle, CURLOPT_HEADERFUNCTION, receive_header);
    set_option(handle, CURLOPT_HEADERDATA, &output);
    set_option(handle, CURLOPT_WRITEFUNCTION, collect);
    set_option(handle, CURLOPT_WRITEDATA, &output);
    if (curl_easy_perform(handle) != CURLE_OK || !output.headers_complete) {
        throw std::runtime_error("Unix HTTP unavailable");
    }
    return std::move(output.response);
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
