const std::string auth_token(64, 'd');
const std::string live_token(64, 'e');
const std::string owner(64, 'a');
const std::string staff(64, 'b');
const std::string denied(64, 'c');
constexpr std::array editions{"GeoLite2-ASN", "GeoLite2-City", "GeoLite2-Country"};
constexpr std::string_view databases = "/api/v1/stage4/hub/maxminddb";
constexpr std::string_view automatic = "/api/v1/stage4/hub/maxminddb/automatic";
constexpr auto digest = "X-DC24H-Stage4-Session-Digest";
constexpr auto form_type = "application/x-www-form-urlencoded";

mode_t permissions(const fs::path& entry) {
    return static_cast<mode_t>(fs::status(entry).permissions()) & 0777;
}

struct Request {
    std::string method;
    std::string target;
    std::string authorization;
    std::string body;
};

Request read_request(const Fd& socket) {
    const timeval window{5, 0};
    require(::setsockopt(socket.get(), SOL_SOCKET, SO_RCVTIMEO, &window, sizeof(window)) == 0,
            "Cannot bound upstream reads");
    std::string wire;
    std::size_t end;
    const auto read = [&] {
        std::array<char, 4096> chunk{};
        const auto size = ::recv(socket.get(), chunk.data(), chunk.size(), 0);
        require(size > 0, "Upstream HTTP request ended early");
        wire.append(chunk.data(), static_cast<std::size_t>(size));
        require(wire.size() <= 65536, "Upstream HTTP request is too large");
    };
    while ((end = wire.find("\r\n\r\n")) == wire.npos) {
        read();
    }
    Request request;
    std::size_t length = 0;
    std::istringstream headers(wire.substr(0, end));
    require(static_cast<bool>(headers >> request.method >> request.target), "Invalid upstream HTTP request line");
    for (std::string line; std::getline(headers, line);) {
        if (line.ends_with('\r')) {
            line.pop_back();
        }
        if (line.starts_with("Content-Length: ")) {
            length = std::stoul(line.substr(16));
        } else if (line.starts_with("Authorization: ")) {
            request.authorization = line.substr(15);
        }
    }
    require(length <= 16384, "Unexpected upstream HTTP body limit");
    while (wire.size() - end - 4 < length) {
        read();
    }
    request.body = wire.substr(end + 4, length);
    return request;
}

class Upstream {
public:
    explicit Upstream(const fs::path& path) : listener_(listen_unix(path)) {
        require(::chmod(path.c_str(), 0600) == 0, "Cannot protect upstream socket");
        worker_ = std::jthread([this](std::stop_token stop) {
            try {
                while (!stop.stop_requested()) {
                    pollfd ready{listener_.get(), POLLIN, 0};
                    const auto result = ::poll(&ready, 1, 50);
                    if (result == 0 || (result < 0 && errno == EINTR)) {
                        continue;
                    }
                    require(result == 1 && (ready.revents & POLLIN), "Cannot poll upstream socket");
                    const Fd peer(::accept4(listener_.get(), nullptr, nullptr, SOCK_CLOEXEC));
                    require(peer.get() >= 0, "Cannot accept upstream connection");
                    auto request = read_request(peer);
                    const auto [status, response] = reply(request);
                    std::string interim;
                    std::string headers;
                    std::size_t declared_length;
                    {
                        const std::lock_guard lock(mutex_);
                        requests_.push_back(std::move(request));
                        interim = interim_response_;
                        headers = response_headers_;
                        declared_length = response_length_.value_or(response.size());
                    }
                    send_all(peer.get(), interim + "HTTP/1.1 " + std::to_string(status) + " Fixture\r\n" + headers +
                        "Content-Length: " + std::to_string(declared_length) + "\r\n\r\n" + response);
                }
            } catch (...) {
                const std::lock_guard lock(mutex_);
                error_ = std::current_exception();
            }
        });
    }

    std::vector<Request> seen() const {
        const std::lock_guard lock(mutex_);
        if (error_) {
            std::rethrow_exception(error_);
        }
        return requests_;
    }

    void set_response_headers(std::string headers, std::optional<std::size_t> declared_length = std::nullopt,
                              std::string interim = {}) {
        const std::lock_guard lock(mutex_);
        response_headers_ = std::move(headers);
        response_length_ = declared_length;
        interim_response_ = std::move(interim);
    }

private:
    static std::pair<int, std::string> reply(const Request& request) {
        if (request.target == "/api/v1/stage4/admin" && request.body.starts_with("operation=maxminddb.")) {
            if (request.body.ends_with("session_digest=" + denied)) {
                return {401, R"({"error":"unauthorized"})"};
            }
            if (request.body.starts_with("operation=maxminddb.install&") &&
                !request.body.ends_with("session_digest=" + owner)) {
                return {403, R"({"error":"forbidden"})"};
            }
            return {200, R"({"authorized":true})"};
        }
        return {200, R"({"schema":2,"safe":true})"};
    }

    Fd listener_;
    mutable std::mutex mutex_;
    std::vector<Request> requests_;
    std::string response_headers_ = "Content-Type: application/json\r\n";
    std::optional<std::size_t> response_length_;
    std::string interim_response_;
    std::exception_ptr error_;
    std::jthread worker_;
};

struct Reply {
    int status;
    std::string body;

    Json json() const { return Json::parse(body); }
};

class Fixture {
public:
    explicit Fixture(uid_t peer = ::geteuid())
        : paths{root.path / "bridge.sock", {make_socket_path("hub"), root.path / "hub/api.token"},
                {make_socket_path("live"), root.path / "live/api.token"}},
          upstream(paths.authority.socket), token_file(paths.authority.token), bridge_socket(paths.socket),
          server(paths, peer, authority()), thread([&](std::stop_token stop) { server.run(stop, false); }) {}

    Reply request(const char* method, std::string_view target, Fields headers = {}, std::string_view body = {},
                  bool keep_write_open = false) const {
        const Fd socket(::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
        sockaddr_un address{};
        address.sun_family = AF_UNIX;
        const auto& file = bridge_socket.native();
        require(file.size() < sizeof(address.sun_path), "Bridge fixture socket path is too long");
        std::copy(file.begin(), file.end(), address.sun_path);
        if (::connect(socket.get(), reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
            return {0, {}};
        }
        const timeval timeout{10, 0};
        require(::setsockopt(socket.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0,
                "Cannot set bridge fixture socket timeout");
        auto wire = std::string(method) + " " + std::string(target) + " HTTP/1.1\r\nHost: localhost\r\n";
        if (!body.empty() && !headers.contains("Content-Length")) {
            headers.emplace("Content-Length", std::to_string(body.size()));
        }
        for (const auto& [key, value] : headers) {
            wire += key + ": " + value + "\r\n";
        }
        wire += "\r\n";
        wire += body;
        for (std::size_t offset = 0; offset < wire.size();) {
            const auto sent = ::send(socket.get(), wire.data() + offset, wire.size() - offset, MSG_NOSIGNAL);
            if (sent <= 0) {
                break;
            }
            offset += static_cast<std::size_t>(sent);
        }
        if (!keep_write_open) { (void)::shutdown(socket.get(), SHUT_WR); }
        std::string response;
        for (std::array<char, 4096> block{};;) {
            const auto size = ::recv(socket.get(), block.data(), block.size(), 0);
            if (size <= 0) {
                if (size < 0 && errno != ECONNRESET) {
                    throw std::runtime_error("Bridge fixture I/O failed");
                }
                break;
            }
            response.append(block.data(), static_cast<std::size_t>(size));
            require(response.size() <= 65536 + 4096, "Oversized bridge fixture response");
        }
        if (response.empty()) {
            return {0, {}};
        }
        if (keep_write_open) {
            require(::send(socket.get(), "x", 1, MSG_NOSIGNAL | MSG_DONTWAIT) == 1,
                    "Bridge closed the upload reader before the client received the refusal");
        }
        std::istringstream first(response);
        std::string version;
        int status = 0;
        const auto end = response.find("\r\n\r\n");
        require((first >> version >> status) && end != response.npos, "Malformed bridge fixture response");
        return {status, response.substr(end + 4)};
    }

    void expect(std::string_view target, int status, const char* method = "GET",
                Fields headers = {}, std::string_view body = {}) const {
        require(request(method, target, headers, body).status == status, "Unexpected bridge status for " + std::string(target));
    }

    void early_denial(std::string_view target, int status, Fields headers, std::string_view body) const {
        const auto response = request("POST", target, headers, body);
        require(response.status == status || response.status == 0, "Early bridge refusal returned an unexpected status");
    }

    Reply install(long long epoch, bool wrong_city = false, const std::string& who = owner) const;
    Reply configure(std::string_view body, const std::string& who = owner) const {
        return request("POST", automatic, {{digest, who}, {"Content-Type", form_type}}, body);
    }

    const TestDirectory root{"dc24h-stage4-bridge"};
    const BridgePaths paths;
    Upstream upstream;
    const fs::path token_file;
    const fs::path bridge_socket;

private:
    fs::path make_socket_path(const char* name) {
        const auto directory = root.path / name;
        fs::create_directory(directory);
        require(::chmod(directory.c_str(), 0700) == 0, "Cannot protect bridge fixture directory");
        return directory / "api.sock";
    }

    std::string authority() const {
        write_private_file(token_file, auth_token + '\n');
        return checked_hub_credentials(paths.authority, ::geteuid());
    }

    BridgeServer server;
    const std::jthread thread;
};

void check_request(const Request& request, std::string_view method, std::string_view path, const std::string& token) {
    require(request.method == method && request.target == path, "Unexpected upstream HTTP route");
    require(request.authorization == "Bearer " + token, "Unexpected upstream bearer");
}

void tls_routes() {
    const Fixture fixture;
    constexpr auto target = "/api/v1/stage4/tls/renewal";
    const Fields form{{"Content-Type", form_type}};
    fixture.expect(target, 200, "POST", form, "operation=status");
    fixture.early_denial("/api/v1/tls/reload", 404, form, "operation=status");
    fixture.early_denial("/api/v1/stage4/tls/renewal/check", 404, form, "operation=status");
    fixture.expect(target, 404);
    const auto seen = fixture.upstream.seen();
    require(seen.size() == 1, "The bridge forwarded extra TLS requests");
    check_request(seen.front(), "POST", target, auth_token);
}

void allowlist() {
    const Fixture fixture;
    require(permissions(fixture.bridge_socket) == 0660, "Unexpected bridge socket mode");
    const auto reply = fixture.request("POST", "/api/v1/admin/access",
        {{"Content-Type", form_type}, {"Authorization", "Bearer attacker"}}, "proof=synthetic");
    require(reply.status == 200 && reply.json().at("safe") == true, "Bridge did not reach authorization upstream");
    for (const auto* target : {"/api/v1/management", "/api/v1/status", "/api/v1/stage4/identity-summary"}) {
        fixture.expect(target, 200);
    }
    for (const auto* target : {"/api/v1/accounts", "/api/v1/users", "/api/v1/admin/access"}) {
        fixture.expect(target, 404);
    }
    for (const auto* target : {"/api/v1/stage4/identity-summary", "/api/v1/management"}) {
        fixture.expect(target, 404, "POST");
    }
    const auto seen = fixture.upstream.seen();
    require(seen.size() == 4, "Bridge allowed unexpected routes");
    check_request(seen.front(), "POST", "/api/v1/admin/access", auth_token);
}

void framing() {
    const Fixture fixture;
    fixture.early_denial("/api/v1/admin/access", 400, {{"Content-Type", form_type}, {"Transfer-Encoding", "chunked"}}, "x=1");
    fixture.early_denial("/api/v1/admin/access", 400, {{"Content-Type", form_type}, {"Content-Length", "16385"}}, "x=1");
    fixture.expect("/api/v1/status", 400, "GET", {{"Content-Length", "2"}});
    require(fixture.upstream.seen().empty(), "Bridge forwarded a malformed request");
}

void upstream_response_type() {
    Fixture fixture;
    constexpr auto status = "/api/v1/status";
    for (const auto* headers : {"", "Content-Type: text/html\r\n", "Content-Type: application/jsonp\r\n",
            "Content-Type: application/json; charset=iso-8859-1\r\n",
            "Content-Type: application/json; charset=utf-8, text/plain\r\n",
            "Content-Type: application/json\r\ncontent-type: application/json\r\n"}) {
        fixture.upstream.set_response_headers(headers);
        const auto reply = fixture.request("GET", status);
        require(reply.status == 502 && reply.json() == Json{{"error", "unavailable"}},
                "Unexpected private response media type reached the panel");
    }

    const auto accepted = "cONTent-tYPE: Application/JSON ; charset = \"UTF-8\"\r\n";
    fixture.upstream.set_response_headers(accepted, 1024);
    const auto truncated = fixture.request("GET", status);
    require(truncated.status == 502 && truncated.json() == Json{{"error", "unavailable"}},
            "Truncated private reply reached the panel");

    fixture.upstream.set_response_headers(accepted, 65537);
    require(fixture.request("GET", status).status == 502, "Oversized private reply reached the panel");
    fixture.upstream.set_response_headers("", std::nullopt,
        "HTTP/1.1 103 Early Hints\r\nContent-Type: application/json\r\n\r\n");
    require(fixture.request("GET", status).status == 502, "Informational headers hid a missing final Content-Type");

    fixture.upstream.set_response_headers("Content-Type: text/plain\r\n");
    const auto authorization = fixture.request("GET", databases, {{digest, owner}});
    require(authorization.status == 503 && authorization.json() == Json{{"error", "maxminddb_unavailable"}},
            "MaxMind accepted an authorization response with the wrong media type");
    bool tls_denied = false;
    try { (void)dc24h::stage4::serving_tls("GET", fixture.paths.authority); }
    catch (const std::runtime_error&) { tls_denied = true; }
    require(tls_denied, "TLS service accepted a response with the wrong media type");

    fixture.upstream.set_response_headers(accepted, std::nullopt,
        "HTTP/1.1 103 Early Hints\r\nContent-Type: text/plain\r\n\r\n");
    require(fixture.request("GET", status).json().at("safe") == true, "Private response did not recover");
    require(fixture.request("GET", databases, {{digest, owner}}).status == 200, "MaxMind authorization did not recover");
}
