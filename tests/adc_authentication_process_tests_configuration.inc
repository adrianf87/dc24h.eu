std::string form_encode(std::string_view input) {
    constexpr std::string_view hex = "0123456789ABCDEF";
    std::string encoded;
    for (const unsigned char ch : input) {
        if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
            ch == '-' || ch == '_' || ch == '.') {
            encoded += static_cast<char>(ch);
        } else {
            encoded += '%';
            encoded += hex[ch >> 4U];
            encoded += hex[ch & 0xFU];
        }
    }
    return encoded;
}

void includes(std::string_view text, std::string_view part,
              std::source_location where = std::source_location::current()) {
    require(text.find(part) != text.npos, "Missing expected text", where);
}

void starts(std::string_view text, std::string_view prefix,
            std::source_location where = std::source_location::current()) {
    require(text.starts_with(prefix), "Unexpected prefix", where);
}

void excludes(std::string_view text, std::initializer_list<std::string_view> parts,
              std::source_location where = std::source_location::current()) {
    for (const auto part : parts) {
        require(text.find(part) == text.npos, "Found forbidden text", where);
    }
}

std::vector<std::string> split(std::string_view text, std::string_view delimiter) {
    std::vector<std::string> result;
    for (auto position = text.find(delimiter); position != text.npos; position = text.find(delimiter)) {
        result.emplace_back(text.substr(0, position));
        text.remove_prefix(position + delimiter.size());
    }
    result.emplace_back(text);
    return result;
}

std::string replaced(std::string text, std::string_view from, std::string_view to) {
    for (auto offset = text.find(from); offset != text.npos; offset = text.find(from, offset + to.size())) {
        text.replace(offset, from.size(), to);
    }
    return text;
}

std::size_t count(std::string_view text, std::string_view part) {
    std::size_t occurrences = 0;
    for (auto offset = text.find(part); offset != text.npos; offset = text.find(part, offset + part.size())) {
        ++occurrences;
    }
    return occurrences;
}

std::pair<std::string, std::string> identity_pair(unsigned seed) {
    TigerDigest pid{};
    for (std::size_t i = 0; i < pid.size(); ++i) {
        pid[i] = static_cast<std::uint8_t>(seed + i);
    }
    return {encode_base32(pid), encode_base32(tiger(pid))};
}

std::string response(std::string_view nonce, std::string_view secret = password) {
    const auto salt = decode_nonce(nonce);
    std::vector<std::uint8_t> value(secret.begin(), secret.end());
    value.insert(value.end(), salt.begin(), salt.end());
    return encode_base32(tiger(value));
}

struct Options {
    std::string hub;
    std::string core_fixture;
    std::string openssl;
    std::string ncdc;
    fs::path source;
    std::string owner_cli;
};

class Socket {
public:
    explicit Socket(Fd descriptor);
    static Socket tcp(unsigned port, const char* source);
    static Socket local(const fs::path& path);
    static Socket listen_local(const fs::path& path);
    static Socket occupy_tcp();

    Socket accept() const;
    unsigned port() const;
    int fd() const { return descriptor_.get(); }
    void close() { descriptor_ = Fd(); }
    void timeout(std::chrono::milliseconds duration) const;
    void send(std::string_view text) const;
    std::optional<std::string> receive() const;
    std::string read_all() const;

private:
    Fd descriptor_;
};

struct Config {
    Config(const Options& options, std::string_view database, const fs::path& key,
           bool require_tls = true, std::string_view policy = {}, unsigned login_timeout = 2);
    void append(std::string_view text) const;
    void enable_api();
    Json api(std::string_view path = "/api/v1/status", const Form& form = {}, int status = 200,
             std::source_location where = std::source_location::current()) const;

    const TestDirectory directory;
    const fs::path ini;
    const fs::path cert;
    const fs::path api_socket;
    std::string token;
};

class Hub {
public:
    Hub(const Options& options, const Config& config, bool log_connections = false,
        const std::vector<std::string>& environment = {}, bool pause_restart = false);
    std::string log() const;
    void wait_for(const std::function<bool()>& condition);
    unsigned port(bool secure) const;
    void next_generation();
    void stop();
    pid_t pid() const { return child_->pid(); }
    void stop_while_restarting();

private:
    const TestDirectory directory_;
    const fs::path log_file_;
    const fs::path output_file_;
    Fd pause_input_;
    std::unique_ptr<Child> child_;
    std::size_t log_start_ = 0;
};

class Peer {
public:
    Peer(const Hub& hub, const Config& config, bool secure = true, const char* source = nullptr);
    void send(const std::string& wire);
    std::string line();
    std::optional<std::string> try_line();
    void handshake();
    std::string identity(const std::string& nick, unsigned seed) const;
    std::string identify(const std::string& nick = "RegisteredADC", unsigned seed = 7);
    std::string challenge(const std::string& nick = "RegisteredADC", unsigned seed = 7);
    void answer(std::string_view nonce, std::string_view secret = password);
    std::string authenticate(const std::string& nick = "RegisteredADC", unsigned seed = 7,
                             std::string_view secret = password);
    std::vector<std::string> login(const std::string& nick, unsigned seed, const std::string& greeting = welcome,
                                   std::optional<unsigned> share = {});
    std::string finish(const std::string& greeting = welcome);
    void refused(std::string first, std::string_view status = "ISTA 223 ");
    void refused();
    void terminal(bool close_notify = false, std::source_location where = std::source_location::current());
    void silence(std::chrono::milliseconds duration);
    void close();
    void timeout(std::chrono::milliseconds duration) const { socket_.timeout(duration); }
    std::string bot_reply();
    std::string bot_reply(const std::string& wire) const;
    void chat(const std::string& message);
    std::string command(const std::string& message);

    std::string sid;
    std::string bot_sid;

private:
    std::vector<std::string> roster();
    std::optional<std::string> receive();
    Socket socket_;
    TlsContext tls_context_{nullptr, SSL_CTX_free};
    TlsSession tls_{nullptr, SSL_free};
    std::string pending_;
};

Socket::Socket(Fd descriptor) : descriptor_(std::move(descriptor)) {
    require(fd() >= 0, "Cannot open fixture socket");
    timeout(3s);
}

Socket Socket::tcp(unsigned port, const char* source) {
    Socket socket(socket_fd(AF_INET));
    if (source != nullptr) {
        const auto address = ipv4(0, source);
        require(::bind(socket.fd(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0,
                "Cannot bind fixture source IP");
    }
    const auto address = ipv4(port);
    require(::connect(socket.fd(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0,
            "Cannot connect to fixture TCP listener");
    return socket;
}

Socket Socket::local(const fs::path& path) {
    Socket socket(socket_fd(AF_UNIX));
    const auto address = unix_address(path);
    require(::connect(socket.fd(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0,
            "Cannot connect to fixture Unix socket");
    return socket;
}

Socket Socket::listen_local(const fs::path& path) {
    Socket socket(socket_fd(AF_UNIX));
    const auto address = unix_address(path);
    require(::bind(socket.fd(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0 &&
            ::listen(socket.fd(), 1) == 0, "Cannot open fixture Unix listener");
    return socket;
}

Socket Socket::occupy_tcp() {
    Socket socket(socket_fd(AF_INET));
    const auto address = ipv4(0);
    require(::bind(socket.fd(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0 &&
            ::listen(socket.fd(), 1) == 0, "Cannot reserve fixture TCP port");
    return socket;
}

Socket Socket::accept() const {
    return Socket(Fd(::accept4(fd(), nullptr, nullptr, SOCK_CLOEXEC)));
}

unsigned Socket::port() const {
    sockaddr_in address{};
    socklen_t size = sizeof(address);
    require(::getsockname(fd(), reinterpret_cast<sockaddr*>(&address), &size) == 0, "Cannot read fixture TCP port");
    return ntohs(address.sin_port);
}

void Socket::timeout(std::chrono::milliseconds duration) const {
    const timeval value{duration.count() / 1000, (duration.count() % 1000) * 1000};
    require(::setsockopt(fd(), SOL_SOCKET, SO_RCVTIMEO, &value, sizeof(value)) == 0 &&
            ::setsockopt(fd(), SOL_SOCKET, SO_SNDTIMEO, &value, sizeof(value)) == 0,
            "Cannot configure fixture socket timeout");
}

void Socket::send(std::string_view text) const {
    while (!text.empty()) {
        const auto sent = ::send(fd(), text.data(), text.size(), MSG_NOSIGNAL);
        if (sent < 0 && errno == EINTR) {
            continue;
        }
        require(sent > 0, "Fixture socket write failed");
        text.remove_prefix(static_cast<std::size_t>(sent));
    }
}

std::optional<std::string> Socket::receive() const {
    std::array<char, 4096> buffer{};
    ssize_t size;
    do {
        size = ::recv(fd(), buffer.data(), buffer.size(), 0);
    } while (size < 0 && errno == EINTR);
    if (size < 0 && timed_out()) {
        return std::nullopt;
    }
    require(size >= 0, "Fixture socket read failed");
    return std::string(buffer.data(), static_cast<std::size_t>(size));
}

std::string Socket::read_all() const {
    std::string result;
    for (;;) {
        const auto chunk = receive();
        require(chunk.has_value(), "Fixture socket read timed out");
        if (chunk->empty()) {
            return result;
        }
        result += *chunk;
        require(result.size() <= 1024 * 1024, "Fixture HTTP reply exceeded its bound");
    }
}

Config::Config(const Options& options, std::string_view database, const fs::path& key,
               bool require_tls, std::string_view policy, unsigned login_timeout)
    : directory("dc24h-adc"), ini(directory.path / "hub.ini"),
      cert(directory.path / "certificate.pem"), api_socket(directory.path / "admin.sock") {
    const auto private_key = directory.path / "private.pem";
    create_loopback_certificate(options.openssl, cert, private_key, directory.path / "openssl.log");
    write_private_file(ini, "[network]\nlisten=127.0.0.1:0\nadcs_listen=127.0.0.1:0\n"
                       "[tls]\ncertificate=" + cert.string() + "\nprivate_key=" + private_key.string() + "\n" +
                       std::string(database) + "[authentication]\nenabled=on\nkey_file=" + key.string() +
                       "\nrequire_tls=" + (require_tls ? "on" : "off") +
                       "\n[security]\nlogin_timeout=" + std::to_string(login_timeout) + "\nmax_accepts_per_minute=1000\n"
                       "[chat]\nwelcome_message=Authentication ready.\n" + std::string(policy));
}

void Config::append(std::string_view text) const {
    std::ofstream output(ini, std::ios::app);
    output << text;
    output.close();
    require(output.good(), "Cannot update fixture INI");
}

void Config::enable_api() {
    token = random_token();
    write_private_file(directory.path / "admin.token", token + "\n");
    append("\n[api]\nenabled=on\nsocket=admin.sock\ntoken_file=admin.token\n");
}

Json Config::api(std::string_view path, const Form& form, int status, std::source_location where) const {
    const auto started = std::chrono::steady_clock::now();
    const auto peer = Socket::local(api_socket);
    peer.timeout(4s);
    std::string request = std::string(form.empty() ? "GET " : "POST ") + std::string(path) +
                          " HTTP/1.1\r\nHost: local\r\nAuthorization: Bearer " + token + "\r\n";
    if (form.empty()) {
        peer.send(request + "\r\n");
    } else {
        std::string body;
        for (const auto& [key, value] : form) {
            if (!body.empty()) {
                body += '&';
            }
            body += form_encode(key) + '=' + form_encode(value);
        }
        peer.send(request + "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: " +
                  std::to_string(body.size()) + "\r\n\r\n" + body);
    }
    const auto reply = peer.read_all();
    // Several steps use the same endpoint. Identify the caller without dumping the reply or submitted data.
    if (!reply.starts_with("HTTP/1.1 " + std::to_string(status) + " ")) {
        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started);
        const auto code = reply.starts_with("HTTP/1.1 ") ? reply.substr(9, 3) : std::string{};
        const bool numeric = code.size() == 3 && code.find_first_not_of("0123456789") == code.npos;
        require(false, "Expected HTTP " + std::to_string(status) + " for " + std::string(path) + ", got " +
            (numeric ? code : "invalid status") + " after " + std::to_string(elapsed.count()) + " ms", where);
    }
    const auto body = reply.find("\r\n\r\n");
    require(body != reply.npos, "Incomplete fixture HTTP response", where);
    return Json::parse(reply.substr(body + 4), nullptr, false);
}
