struct Programs {
    std::string hub;
    std::string openssl;
    std::string self;
    std::string sudo;
    std::string setpriv;
};

void replace_once(std::string& value, std::string_view from, std::string_view to) {
    const auto position = value.find(from);
    require(position != value.npos, "Expected fixture configuration entry is missing");
    value.replace(position, from.size(), to);
}

void contains(std::string_view text, std::string_view value,
              std::source_location where = std::source_location::current()) {
    require(text.find(value) != text.npos, "Expected text was not present: " + std::string(value), where);
}

void excludes(std::string_view text, std::string_view value,
              std::source_location where = std::source_location::current()) {
    require(text.find(value) == text.npos, "Private or unexpected text was present", where);
}

std::string form_field(std::string_view field) {
    constexpr std::string_view alphanumeric = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~";
    constexpr auto digits = "0123456789ABCDEF";
    std::string encoded;
    for (const unsigned char byte : field) {
        if (alphanumeric.find(static_cast<char>(byte)) != alphanumeric.npos) {
            encoded += static_cast<char>(byte);
        } else if (byte == ' ') {
            encoded += '+';
        } else {
            encoded += '%';
            encoded += digits[byte >> 4];
            encoded += digits[byte & 15];
        }
    }
    return encoded;
}

std::string form(const Json& values) {
    std::string body;
    for (const auto& [key, value] : values.items()) {
        if (!body.empty()) {
            body += '&';
        }
        body += form_field(key) + '=' + form_field(value.get_ref<const std::string&>());
    }
    return body;
}

struct Request {
    std::string_view method = "GET";
    std::string_view target = status_route;
    bool auth = true;
    std::string_view headers{};
    std::string_view body{};
    bool fragmented = false;
    std::size_t limit = 12 * 1024;
};

class Fixture {
public:
    explicit Fixture(const Programs& programs, std::string_view extra = {}, bool tls = false)
        : programs_(programs), tls_(nullptr, SSL_CTX_free) {
        write_private_file(ini, network_config);
        api = enable_api(ini, folder);
        auto config = read_file(ini) + '\n' + std::string(extra);
        if (tls) {
            const auto cert = folder / "certificate.pem";
            create_loopback_certificate(programs.openssl, cert, folder / "private.pem", folder / "openssl.log");
            tls_ = trust_loopback_certificate(cert);
            config += tls_config;
        }
        write_private_file(ini, config);
    }

    void start(std::vector<std::string> arguments = {}, bool polish = false) {
        require(!child_, "Fixture hub already started");
        arguments.insert(arguments.begin(), {programs_.hub, "--config", ini.string()});
        child_ = std::make_unique<Child>(std::move(arguments), log);
        port = wait_hub_listener(*child_, log, polish ? "Sieć nasłuchuje na 127.0.0.1:" :
                                                       "Network listening on 127.0.0.1:");
        if (tls_) {
            tls_port_ = wait_hub_listener(*child_, log, "ADCS listening on 127.0.0.1:");
        }
    }

    std::string stop(int signal_number = SIGTERM) {
        child_->signal(signal_number, "API fixture hub");
        require(child_->wait(4s, "API fixture hub shutdown") == 0, "API fixture hub failed");
        child_.reset();
        return read_file(log);
    }

    void crash() {
        child_->signal(SIGKILL, "API fixture hub");
        require(child_->wait(4s, "API fixture hub termination") == 128 + SIGKILL, "Hub was not killed");
        child_.reset();
    }

    int cli(std::vector<std::string> arguments = {}) const {
        arguments.insert(arguments.begin(), {programs_.hub, "--config", ini.string()});
        Child child(std::move(arguments), cli_log);
        return child.wait(5s, "fixture hub CLI");
    }

    pid_t pid() const { return child_->pid(); }
    Fd connect() const { return connect_api(api.endpoint); }
    AdcPeer peer(bool encrypted = false) const {
        return AdcPeer(connect_ipv4_loopback(encrypted ? tls_port_ : port), encrypted ? &tls_ : nullptr);
    }

    std::string raw(std::string_view request, std::size_t limit = 12 * 1024, bool fragmented = false) const {
        const auto socket = connect();
        if (fragmented) {
            for (std::size_t i = 0; i < request.size(); ++i) {
                send_all(socket.get(), request.substr(i, 1));
            }
        } else {
            send_all(socket.get(), request);
        }
        return read_api_reply(socket, limit);
    }

    std::string request(const Request& request = {}) const {
        const auto token = request.auth ? std::string_view(api.token) : std::string_view{};
        auto message = api_request_head(request.method, request.target, token);
        message.append(request.headers).append("\r\n").append(request.body);
        return raw(message, request.limit, request.fragmented);
    }

    ApiResponse decode(std::string_view reply, unsigned code = 200, bool head = false,
                       std::source_location where = std::source_location::current()) const {
        auto result = parse_api_reply(reply);
        require(result.status == code, "Expected HTTP " + std::to_string(code) +
                ", got " + std::to_string(result.status), where);
        require(result.headers.at("connection") == "close" && result.headers.at("cache-control") == "no-store" &&
                result.headers.at("content-type") == "application/json; charset=utf-8" &&
                result.headers.at("x-content-type-options") == "nosniff", "Unexpected fixture API headers", where);
        require(result.body.size() == (head ? 0 : std::stoul(result.headers.at("content-length"))),
                "Incorrect API response length", where);
        return result;
    }

    Json get(std::string_view route = status_route, bool auth = true, unsigned code = 200,
             std::size_t limit = 12 * 1024, std::source_location where = std::source_location::current()) const {
        return Json::parse(decode(request({.target = route, .auth = auth, .limit = limit}), code, false, where).body);
    }

    Json post(std::string_view route, const Json& values, unsigned code = 200, bool auth = true,
              std::source_location where = std::source_location::current()) const {
        const auto body = form(values);
        const auto headers = "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: " +
                             std::to_string(body.size()) + "\r\n";
        return Json::parse(decode(request({"POST", route, auth, headers, body}), code, false, where).body);
    }

    Json status(std::string_view token = {}) const {
        return fetch_status(api.endpoint, token.empty() ? std::string_view(api.token) : token);
    }

    const TestDirectory directory{"dc24h-api"};
    const fs::path& folder = directory.path;
    const fs::path ini = folder / "hub.ini";
    const fs::path log = folder / "hub.log";
    const fs::path cli_log = folder / "cli.log";
    const fs::path token_file = folder / "admin.token";
    ApiCredentials api;
    unsigned port = 0;

private:
    const Programs& programs_;
    TlsContext tls_;
    unsigned tls_port_ = 0;
    std::unique_ptr<Child> child_;
};

void hub_name(const Programs& programs) {
    Fixture fx(programs, "[hub]\nname_file=hub-name.txt\n", true);
    const auto file = fx.folder / "hub-name.txt";
    write_private_file(file, "Polska\n");
    fx.start();
    auto peer = fx.peer();
    contains(peer.login("HubNameTester", 42, {.hub_name = "Polska"})[0], " NIPolska ");
    auto secure = fx.peer(true);
    contains(secure.login("SecureNameTester", 43, {.hub_name = "Polska"})[0], " NIPolska ");
    require(peer.line().starts_with("BINF " + secure.sid + ' '));
    require(fx.get(name_route) == Json{{"name", "Polska"}, {"editable", true}});
    fx.post(name_route, {{"name", "Europe"}}, 401, false);
    fx.post(name_route, {{"name", "Europe\nNowa linia"}}, 400);
    // A standalone combining acute accent is NFC. Following the I in NI it is not.
    fx.post(name_route, {{"name", "\u0301Polska"}}, 400);
    require(read_file(file) == "Polska\n");
    constexpr auto updated = "Europe Północ";
    constexpr auto inf = R"( NIEurope\sPółnoc )";
    require(fx.post(name_route, {{"name", updated}}) == Json{{"name", updated}, {"editable", true}});
    contains(peer.line(), inf);
    contains(secure.line(), inf);
    const auto server = fx.status().at("server");
    require(server.at("hub_name") == updated && server.at("name") == "dc24h.eu" &&
            server.at("version") == dc24h::version);
    require(read_file(file) == std::string(updated) + '\n');
    fx.stop();
    fx.start();
    auto restarted = fx.peer();
    contains(restarted.login("NewNameTester", 44, {.hub_name = updated})[0], inf);
}

void hub_profile(const Programs& programs) {
    Fixture fx(programs, "[hub]\nprofile_file=hub-profile.ini\n");
    const auto file = fx.folder / "hub-profile.ini";
    write_private_file(file, "name=Polska\ndescription=Direct Connect Polska\ntopic=Rozmowy\n");
    fx.start();
    auto peer = fx.peer();
    const auto initial_frames = peer.login("ProfileTester", 45, {.hub_name = "Polska"});
    contains(initial_frames[0], R"(DEDirect\sConnect\sPolska)");
    contains(initial_frames[1], "NIdc24h.eu");
    require(peer.line() == R"(IMSG Topic:\sRozmowy)");
    const Json defaults{{"bot_nickname", "dc24h.eu"}, {"bot_description", "Hub command bot"},
                        {"send_user_info", 0}, {"editable", true}};
    auto expected = defaults;
    expected.update(Json{{"name", "Polska"}, {"description", "Direct Connect Polska"}, {"topic", "Rozmowy"}});
    require(fx.get(profile_route) == expected);
    fx.post(profile_route, {{"name", "Polska"}, {"description", "Zażółć\ntest"}, {"topic", "Środa"}}, 400);
    fx.post(profile_route, {{"name", "Polska"}, {"description", "\u0301Opis"}, {"topic", "Środa"}}, 400);
    fx.post(profile_route, {{"name", "Polska"}, {"description", "Opis"}, {"topic", "Środa"},
        {"bot_nickname", "\u0301Pomoc"}, {"bot_description", "Pomoc huba"}}, 400);
    fx.post(profile_route, {{"name", "Polska"}, {"description", "Opis"}, {"topic", "Środa"},
        {"bot_nickname", "Pomoc"}, {"bot_description", "\u0301Pomoc huba"}}, 400);
    std::string long_topic;
    for (int i = 0; i < 129; ++i) {
        long_topic += "ę";
    }
    fx.post(profile_route, {{"name", "Polska"}, {"description", "Opis"}, {"topic", long_topic}}, 400);
    require(fx.get(profile_route) == expected);
    Json saved{{"name", "Polska"}, {"description", "Polska Północ"}, {"topic", "Środowe rozmowy"}};
    expected.update(saved);
    require(fx.post(profile_route, saved) == expected);
    contains(peer.line(), R"( DEPolska\sPółnoc)");
    require(peer.line() == R"(IMSG Topic:\sŚrodowe\srozmowy)");

    saved["bot_nickname"] = "ProfileTester";
    fx.post(profile_route, saved, 400);
    saved.update(Json{{"bot_nickname", "Invalid Bot"}, {"bot_description", "Help"}});
    fx.post(profile_route, saved, 400);
    saved.update(Json{{"bot_nickname", "ProfileTester"}, {"bot_description", "Pomoc huba"}});
    expected.update(saved);
    require(fx.post(profile_route, saved) == expected);
    const auto bot_prefix = "BINF " + peer.bot_sid() + ' ';
    require(peer.line() == bot_prefix + R"(DEPomoc\shuba)");
    const auto rename = "BINF " + peer.sid + " NIProfileRenamed";
    peer.send(rename);
    require(peer.line() == rename);
    require(peer.line() == bot_prefix + "NIProfileTester");
    peer.send("BMSG " + peer.sid + " !help");
    contains(peer.bot_reply(), R"(!help\s[command])");

    const auto server = fx.status().at("server");
    require(server.at("hub_description") == saved.at("description") &&
            server.at("hub_topic") == saved.at("topic") && server.at("bot_nickname") == saved.at("bot_nickname") &&
            server.at("bot_description") == saved.at("bot_description") && server.at("hub_profile_editable") == true &&
            server.at("hub_role_welcome_editable") == false);
    require(fx.post(name_route, {{"name", "Europe"}}) == Json{{"name", "Europe"}, {"editable", true}});
    contains(peer.line(), " NIEurope ");
    fx.stop();
    fx.start();

    auto restarted = fx.peer();
    const auto frames = restarted.login("ProfileReload", 46, {.hub_name = "Europe"});
    contains(frames[0], R"( DEPolska\sPółnoc)");
    contains(frames[1], "NIProfileTester");
    require(restarted.line() == R"(IMSG Topic:\sŚrodowe\srozmowy)");
    saved.update(Json{{"name", "Europe"}, {"topic", ""}});
    require(fx.post(profile_route, saved).at("topic") == "");
    require(restarted.line() == R"(IMSG Topic\scleared.)");
    const auto content = read_file(file);
    contains(content, "\ntopic=\nbot_nickname=ProfileTester\nbot_description=Pomoc huba\n");
    excludes(content, "send_user_info=");
}

void static_profile(const Programs& programs) {
    Fixture fx(programs, "[hub]\nname=Europe\ndescription=European hub\ntopic=Music\nsend_user_info=1\n");
    fx.start();
    require(fx.get(profile_route) == Json{{"name", "Europe"}, {"description", "European hub"}, {"topic", "Music"},
        {"bot_nickname", "dc24h.eu"}, {"bot_description", "Hub command bot"}, {"send_user_info", 1}, {"editable", false}});
}

void login_notice(const Programs& programs) {
    Fixture fx(programs, "[hub]\nprofile_file=hub-profile.ini\n", true);
    constexpr auto name = "Notice Hub";
    write_private_file(fx.folder / "hub-profile.ini", "name=Notice Hub\ndescription=Direct Connect\ntopic=\n");
    fx.start();
    const auto save = [&](const char* flag = nullptr, unsigned code = 200) {
        Json fields = {{"name", name}, {"description", "Direct Connect"}, {"topic", ""}};
        if (flag != nullptr) {
            fields["send_user_info"] = flag;
        }
        return fx.post(profile_route, fields, code);
    };
    const auto help = [](AdcPeer& peer) {
        peer.send("BMSG " + peer.sid + " !help");
        contains(peer.bot_reply(), R"(!help\s[command])");
    };
    const auto notice = [](AdcPeer& peer, std::string_view nick, std::string_view flags) {
        const auto expected = R"(Your\sconnection\sdetails:\n\n[~]\sUsername:\s)" + std::string(nick) +
            R"(\n[~]\sIP:\s127.0.0.1\n[~]\sCountry:\sNo\sdata\n[~]\sCity:\sNo\sdata\n)" + std::string(flags);
        require(peer.bot_reply() == expected, "Unexpected private ADC connection notice");
    };
    auto watcher = fx.peer();
    watcher.login("Watcher", 47, {.hub_name = name});
    help(watcher);
    require(fx.status().at("server").at("hub_send_user_info") == 0);
    save("2", 400);
    require(save("1").at("send_user_info") == 1);
    require(save().at("send_user_info") == 1);
    auto plain = fx.peer();
    plain.handshake();
    plain.send(plain.identity("NoticeADC", adc_identity(48)) + " SUADCS,NATT");
    plain.read_roster();
    plain.read_welcome("NoticeADC", name);
    notice(plain, "NoticeADC", R"([~]\sHub\sTLS:\sNo\n[~]\sClient\sTLS:\sYes\n[~]\sClient\sNAT:\sYes)");
    help(plain);
    require(watcher.line().starts_with("BINF " + plain.sid));
    help(watcher);

    fx.stop();
    fx.start();
    auto secure = fx.peer(true);
    require(secure.tls_version() == TLS1_3_VERSION);
    secure.login("NoticeADCS", 49, {.hub_name = name});
    notice(secure, "NoticeADCS", R"([~]\sHub\sTLS:\s1.3\n[~]\sClient\sTLS:\sNo\n[~]\sClient\sNAT:\sNo)");
    require(save("0").at("send_user_info") == 0);
    auto disabled = fx.peer();
    disabled.login("NoticeDisabled", 50, {.hub_name = name});
    help(disabled);
}
