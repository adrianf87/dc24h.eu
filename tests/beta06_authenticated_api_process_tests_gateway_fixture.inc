std::int64_t unix_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

std::int64_t otp_step() { return unix_ms() / 30000; }

std::string code_now() {
    constexpr std::string_view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    std::string key;
    unsigned bits = 0;
    unsigned count = 0;
    for (const char digit : std::string_view(seed)) {
        bits = (bits << 5) | static_cast<unsigned>(alphabet.find(digit));
        count += 5;
        if (count >= 8) {
            count -= 8;
            key += static_cast<char>((bits >> count) & 255U);
        }
    }
    std::array<unsigned char, 8> message{};
    auto step = static_cast<std::uint64_t>(otp_step());
    for (auto i = message.rbegin(); i != message.rend(); ++i, step >>= 8) {
        *i = static_cast<unsigned char>(step & 255U);
    }
    std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
    unsigned length = 0;
    require(HMAC(EVP_sha1(), key.data(), static_cast<int>(key.size()), message.data(), message.size(),
                 digest.data(), &length) && length == 20, "Cannot generate synthetic TOTP");
    const unsigned offset = digest[length - 1] & 15U;
    const unsigned value = (static_cast<unsigned>(digest[offset] & 127U) << 24) |
        (static_cast<unsigned>(digest[offset + 1]) << 16) | (static_cast<unsigned>(digest[offset + 2]) << 8) |
        digest[offset + 3];
    std::ostringstream result;
    result << std::setfill('0') << std::setw(6) << value % 1000000;
    return result.str();
}

void wait_fresh_step(std::int64_t previous) {
    const auto deadline = Clock::now() + 35s;
    while (otp_step() <= previous) {
        require(Clock::now() < deadline, "Fresh TOTP window did not arrive");
        std::this_thread::sleep_for(250ms);
    }
}

fs::path gateway_directory(const fs::path& root, const fs::path& temporary, const fs::path& historical) {
    const auto live = root / "webadmin";
    require(fs::is_directory(live / "node_modules/tsx"), "Installed Node gateway dependencies required");
    if (historical.empty()) {
        return live;
    }
    verify_checkout(historical);
    constexpr std::array historical_parsers{
        std::pair{"status.ts", "7bd1abc9c38d8f9f62f990fa0aec12c6f992bfab"},
        std::pair{"access.ts", "4d4e16ddd76a34a68934f468e648fc572eeaf193"},
        std::pair{"management.ts", "04e21be677a9cf724ab4428e0aaf7ce6e88fc47d"},
        std::pair{"roles.ts", "d2f9633c5274bd35441cb84319f12c6e2e9d51fc"},
        std::pair{"dashboard.ts", "6cc33927779499f818ad7f81f60f93953cd26785"},
        std::pair{"mute.ts", "67a489e0a35188debda297e83d439aa90978b7b6"},
        std::pair{"kick.ts", "5842501a332eb60952a44472285504fcaed32840"},
        std::pair{"transfer-status.ts", "5149028f891530ecb74e1bbdf57bf7487703eba4"},
        std::pair{"search-status.ts", "7004ab066435eb01e58f8b541a46b21792141221"},
        std::pair{"configuration.ts", "c5004a4c88fcb5460890bd1bcff6a71d1b5d905c"},
        std::pair{"moderation.ts", "d93b76ab72cd4329a49d3e8b485c8f1dcd18ac3b"}};
    const auto fixture = temporary / "historical-identity-gateway";
    private_directory(fixture);
    for (const auto& entry : fs::directory_iterator(live)) {
        const auto name = entry.path().filename();
        if (name != "node_modules" && name != "dist" && name != "coverage" && name != "test-results" &&
            name != "playwright-report") {
            fs::copy(entry.path(), fixture / name, fs::copy_options::recursive | fs::copy_options::copy_symlinks);
        }
    }
    const auto parsers = fixture / "src/lib/beta05";
    private_directory(parsers);
    for (const auto& [name, blob] : historical_parsers) {
        const auto old = historical / "webadmin/src/lib" / name;
        require(fs::is_regular_file(fs::symlink_status(old)) &&
                trim(checked({"git", "-C", historical.string(), "hash-object", old.string()}, 10s)) == blob,
                "Historical gateway parser differs from immutable source");
        write_private_file(parsers / name, read_file(old));
    }
    // The rollback gateway exercises the historical wire parsers while
    // shared transports load their current status contract and limits.
    for (const auto& [module, name] : {std::pair{"remote-gateway-session.ts", "status.ts"},
             std::pair{"remote-gateway-state.ts", "access.ts"}, std::pair{"remote-gateway-state.ts", "management.ts"}}) {
        const auto gateway = fixture / "server" / module;
        auto source = read_file(gateway);
        const auto current = std::string("\"../src/lib/") + name + '"';
        const auto position = source.find(current);
        require(position != source.npos && source.find(current, position + current.size()) == source.npos,
                "Expected one wire parser import in the test gateway");
        source.replace(position, current.size(), std::string("\"../src/lib/beta05/") + name + '"');
        write_private_file(gateway, source);
    }
    fs::create_directory_symlink(fs::canonical(live / "node_modules"), fixture / "node_modules");
    return fixture;
}

void wait_tcp(unsigned port, Session& process) {
    const auto deadline = Clock::now() + 20s;
    while (Clock::now() < deadline && !process.child().poll()) {
        try {
            (void)connect_ipv4_loopback(port, 1s);
            return;
        } catch (const std::runtime_error&) {
            std::this_thread::sleep_for(50ms);
        }
    }
    throw std::runtime_error("Disposable Node gateway readiness failed");
}

void wait_api(const ApiCredentials& api, Session& process, bool serving) {
    const auto deadline = Clock::now() + 15s;
    while (Clock::now() < deadline && !process.child().poll()) {
        if (fs::is_socket(api.endpoint)) {
            try {
                if (fetch_status(api.endpoint, api.token).at("server").at("core_running") == serving) {
                    return;
                }
            } catch (const std::system_error&) {
            }
        }
        std::this_thread::sleep_for(50ms);
    }
    throw std::runtime_error("Disposable API failed to reach the required serving mode");
}

unsigned proof_status(const ApiCredentials& api, const std::string& actor) {
    const auto socket = connect_api(api.endpoint);
    const auto body = "actor_id=" + actor + "&proof=WebAdmin+operator+password!";
    const auto header = api_request_head("POST", "/api/v1/admin/access", api.token) +
        "Content-Type: application/x-www-form-urlencoded\r\nConnection: close\r\nContent-Length: " +
        std::to_string(body.size()) + "\r\n\r\n";
    send_all(socket.get(), header + body);
    return parse_api_reply(read_api_reply(socket)).status;
}

std::vector<std::string> gateway_env(const ApiCredentials& api, const fs::path& files,
                                     const std::string& origin, unsigned port) {
    return {"DC24H_API_SOCKET=" + api.endpoint.string(),
            "DC24H_API_TOKEN_FILE=" + (api.endpoint.parent_path() / "admin.token").string(),
            "DC24H_REMOTE_ORIGIN=" + origin, "DC24H_REMOTE_PORT=" + std::to_string(port),
            "DC24H_REMOTE_MFA_FILE=" + (files / "mfa.json").string(),
            "DC24H_REMOTE_MFA_REPLAY_FILE=" + (files / "replay.jsonl").string(),
            "DC24H_REMOTE_AUDIT_FILE=" + (files / "audit.jsonl").string(),
            "DC24H_REMOTE_PASSKEY_FILE=" + (files / "passkeys.json").string(),
            "DC24H_REMOTE_RATE_LIMIT_FILE=" + (files / "rate-limits.json").string(),
            "DC24H_REMOTE_RP_ID=localhost"};
}

std::string cookie(const HttpResponse& response, std::string_view name = "dc24h_remote") {
    const auto prefix = std::string(name) + '=';
    for (const std::string_view header : response.cookies) {
        const auto value = header.substr(0, header.find(';'));
        if (value.starts_with(prefix) && hex_string(value.substr(prefix.size()), 64)) {
            return std::string(value);
        }
    }
    throw std::runtime_error("Gateway did not issue the expected disposable cookie");
}

Json payload(const HttpResponse& response) {
    return Json::parse(response.body, nullptr, false);
}

class GatewayClient {
public:
    GatewayClient(unsigned port, fs::path ca)
        : origin("https://localhost:" + std::to_string(port)), port_(port), ca_(std::move(ca)) {}

    HttpResponse request(const HttpRequest& value) const {
        return apache_request(port_, value, ca_, false, {}, 5000, "localhost");
    }

    HttpResponse challenge() const {
        auto result = request({"GET", "/remote/v1/challenge"});
        require(result.status == 200, "Actual Apache/Node challenge unavailable");
        return result;
    }

    HttpResponse submit(std::string_view path, const Json& data, const HttpResponse& challenge) const {
        const auto csrf = member(payload(challenge), "csrf");
        require(csrf.is_string() && hex_string(csrf.get<std::string>(), 64), "Gateway challenge CSRF missing");
        const auto body = data.dump();
        return request({"POST", path, {{"Origin", origin}, {"Content-Type", "application/json"},
            {"Cookie", cookie(challenge, "dc24h_remote_init")}, {"X-DC24H-Remote-CSRF", csrf.get<std::string>()}}, body});
    }

    HttpResponse login(const std::string& actor) const {
        return submit("/remote/v1/login", {{"actor_id", actor}, {"password", password}, {"otp", code_now()}},
                      challenge());
    }

    const std::string origin;

private:
    unsigned port_;
    fs::path ca_;
};

void browser_phase(Session& browser, std::string_view expected) {
    const auto result = browser.receive(60s);
    static const std::regex category("client_error:[a-z_0-9]{1,48}");
    require(result == expected, "Chromium " + std::string(expected) + " phase failed: " +
            (std::regex_match(result, category) ? result : "no_verified_result"));
}

double rounded(double value) { return std::round(value * 1000) / 1000; }

Json percentile(const std::vector<double>& sorted, std::size_t frequency) {
    if (sorted.empty()) {
        return nullptr;
    }
    return rounded(sorted.at((sorted.size() * frequency + 99) / 100 - 1));
}

double cpu_seconds(pid_t pid) {
    const auto stat = read_file("/proc/" + std::to_string(pid) + "/stat");
    const auto end = stat.rfind(')');
    require(end != stat.npos, "Missing process CPU data");
    std::istringstream fields(stat.substr(end + 1));
    for (int i = 3; i < 14; ++i) {
        std::string ignored;
        fields >> ignored;
    }
    double user = 0, system = 0;
    const auto ticks = ::sysconf(_SC_CLK_TCK);
    require((fields >> user >> system) && ticks > 0, "Missing process CPU counters");
    return (user + system) / static_cast<double>(ticks);
}

struct Usage {
    std::map<std::string, double> cpu;
    std::map<std::string, long> rss;
};
