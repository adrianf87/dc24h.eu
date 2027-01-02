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
