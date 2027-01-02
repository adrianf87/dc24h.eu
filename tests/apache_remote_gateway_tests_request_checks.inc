HttpResponse GatewayChecks::fetch(HttpRequest request) const {
    if (request.method == "POST" && request.body.empty()) {
        request.headers.try_emplace("Content-Length", "0");
    }
    return apache_request(gateway_.https_port(), request, ca_, false, {}, 4000, "localhost");
}

void GatewayChecks::expect_denied(std::string_view path, std::size_t before, const HttpResponse& response) const {
    const auto after = backend_.count();
    require(response.status != 200 && response.body.find(marker) == response.body.npos &&
            response.body.find(private_marker) == response.body.npos && after == before,
            "Remote gateway did not isolate " + std::string(path) + " (status " +
            std::to_string(response.status) + ", upstream requests " + std::to_string(after - before) + ")");
}

void GatewayChecks::denied(HttpRequest request) const {
    const auto before = backend_.count();
    expect_denied(request.path, before, fetch(std::move(request)));
}

void GatewayChecks::allowed_routes() const {
    const auto before = backend_.count();
    struct Route { std::string_view method, name; };
    const Route routes[]{
        {"GET", "challenge"}, {"POST", "login"}, {"GET", "session"}, {"GET", "summary"}, {"POST", "logout"},
        {"GET", "passkey/devices"}, {"POST", "passkey/login/options"}, {"POST", "passkey/login/finish"},
        {"POST", "passkey/enroll/options"}, {"POST", "passkey/enroll/finish"}, {"POST", "passkey/device/rename"},
        {"POST", "passkey/device/revoke"},
    };
    for (const auto& [method, name] : routes) {
        const auto path = "/remote/v1/" + std::string(name);
        const auto response = fetch({method, path, {{"Origin", origin_},
            {"Sec-Fetch-Site", name == "challenge" ? "none" : "same-origin"}, *cookie.begin()}});
        require(response.status == 200 && response.body == marker, "Allowed remote route was not proxied: " + path);
        require(response.header("Cache-Control") == "no-store" &&
                response.header("X-Content-Type-Options").find("nosniff") != std::string_view::npos &&
                response.header("Cross-Origin-Opener-Policy") == "same-origin" &&
                response.header("Cross-Origin-Resource-Policy") == "same-origin" &&
                response.header("Permissions-Policy").find("camera=()") != std::string_view::npos,
                "Missing remote gateway response headers");
    }
    const auto forwarded = backend_.since(before);
    require(forwarded.size() == std::size(routes), "Unexpected upstream request count");
    for (std::size_t index = 0; index < std::size(routes); ++index) {
        require(forwarded[index].method == routes[index].method &&
                forwarded[index].path == "/remote/v1/" + std::string(routes[index].name), "Unexpected upstream route");
    }
}

void GatewayChecks::stripped_credentials() const {
    const auto before = backend_.count();
    HttpHeaders sent{
        {"authorization", "Bearer browser-secret"}, {"proxy-authorization", "Basic browser-secret"},
        {"x-dc24h-admin-grant", "browser-grant"}, {"x-dc24h-session", "browser-session"},
        {"x-dc24h-csrf", "browser-csrf"}, {"x-forwarded-for", "192.0.2.1"},
        {"x-forwarded-port", "8443"}, {"x-forwarded-prefix", "/admin-api"}, {"x-forwarded-user", "owner"},
        {"x-forwarded-client-cert", "fake-cert"}, {"x-forwarded-uri", "/admin-api/v1/status"},
        {"x-forwarded-method", "POST"}, {"forwarded", "for=192.0.2.1"},
        {"x-original-url", "/api/v1/status"}, {"x-rewrite-url", "/api/v1/status"},
    };
    auto headers = sent;
    headers.insert(cookie.begin(), cookie.end());
    require(fetch({"GET", summary, headers}).status == 200, "Remote summary failed");
    const auto forwarded = backend_.since(before);
    require(forwarded.size() == 1, "Remote summary did not reach the backend once");
    const auto& received = forwarded.front().headers;
    for (const auto& [key, value] : sent) {
        require(!received.contains(key), "Browser-supplied header reached backend: " + key);
    }
    require(!received.contains("x-forwarded-host") && !received.contains("x-forwarded-server"),
            "Apache added proxy identity headers");
    require(received.at("host") == "127.0.0.1:" + std::to_string(backend_.port()),
            "Apache did not set the loopback backend host");
    require(received.at("cookie") == cookie.at("Cookie"), "Remote session cookie was not forwarded");
}

void GatewayChecks::denied_paths() const {
    for (const auto* path : {
        "/api/v1/status", "/admin-api/v1/management", "/management", "/inherited-service/summary",
        "/remote/v1/admin", "/remote/v1/wildcard",
        "/remote/v1/challenge/", "/remote/v1//challenge", "/remote/v1/Challenge", "/remote/v1/%73ummary",
        "/remote/v1/summary%2F", "/remote/v1/summary;ignored=1", "/remote/v1/../api/v1/status",
        "/remote/v1/%2e%2e/api/v1/status", "/.env", "/secret.ini", "/private.key", "/api.token", "/secret.sql",
        "/index.html", "/preview.html", "/assets/local-test.js", "/assets/main-test.js",
        "/remote/v1/%2573ummary", "/remote/v1/summary%2f",
        "/remote/v1/summary%5c", "/remote/v1/summary;ignored", "/remote/v1/summary%00", "/remote/v1/summary%0a",
        "/remote/v1/./summary", "/remote/v1/../v1/summary", "/remote/v1/%2e/summary", "/remote/v1/%2e%2e/v1/summary",
        "/remote/v1/passkey/device/revoke/", "/remote/v1/passkey/device/%72evoke",
        "/remote/v1/passkey/enroll/finish%2f", "/remote/v1/summary?admin=true", "/admin-api/v1/status%00",
    }) {
        denied({.path = path});
    }
}
