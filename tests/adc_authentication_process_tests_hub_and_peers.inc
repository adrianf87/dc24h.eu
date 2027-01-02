void Hub::next_generation() {
    log_start_ = fs::file_size(log_file_);
}

void Hub::stop() {
    const auto start = std::chrono::steady_clock::now();
    child_->signal(SIGTERM, "fixture hub");
    expect_equal(child_->wait(3s, "Fixture hub shutdown"), 0);
    require(std::chrono::steady_clock::now() - start < 2s, "Fixture hub shutdown exceeded its bound");
    expect_equal(read_file(output_file_), "");
    expect_equal(count(log(), "Core stopped"), 1U);
    includes(log(), "Network stopped; all TCP sockets closed");
}

void Hub::stop_while_restarting() {
    wait_for([&] { return !read_file(output_file_).empty(); });
    expect_equal(read_file(output_file_), "restart\n");
    child_->signal(SIGTERM, "restarting fixture hub");
    wait_for([&] { return log().find("Received SIGTERM") != std::string::npos; });
    require(::write(pause_input_.get(), "x", 1) == 1, "Cannot release fixture restart gate");
    pause_input_ = Fd();
    expect_equal(child_->wait(5s, "Restart cancellation"), 0);
    expect_equal(count(log(), "Starting dc24h.eu"), 1U);
}

Peer::Peer(const Hub& hub, const Config& config, bool secure, const char* source)
    : socket_(Socket::tcp(hub.port(secure), source)) {
    if (secure) {
        tls_context_ = trust_loopback_certificate(config.cert);
        tls_ = connect_loopback_tls(tls_context_, socket_.fd());
    }
}

void Peer::send(const std::string& wire) {
    const auto frame = wire + '\n';
    if (!tls_) {
        socket_.send(frame);
        return;
    }
    std::size_t written = 0;
    require(SSL_write_ex(tls_.get(), frame.data(), frame.size(), &written) == 1 && written == frame.size(),
            "Fixture TLS write failed");
}

std::optional<std::string> Peer::receive() {
    if (!tls_) {
        return socket_.receive();
    }
    std::array<char, 4096> buffer{};
    const int size = SSL_read(tls_.get(), buffer.data(), static_cast<int>(buffer.size()));
    if (size > 0) {
        return std::string(buffer.data(), static_cast<std::size_t>(size));
    }
    const int error = SSL_get_error(tls_.get(), size);
    if (error == SSL_ERROR_ZERO_RETURN) {
        return std::string{};
    }
    if (error == SSL_ERROR_WANT_READ || (error == SSL_ERROR_SYSCALL && timed_out())) {
        return std::nullopt;
    }
    require(false, "Fixture TLS read failed");
    return std::nullopt;
}

std::string Peer::line() {
    auto frame = try_line();
    require(frame.has_value(), "Hub timed out before sending a complete ADC reply");
    return std::move(*frame);
}

std::optional<std::string> Peer::try_line() {
    for (auto end = pending_.find('\n'); ; end = pending_.find('\n')) {
        if (end != pending_.npos) {
            auto result = pending_.substr(0, end);
            pending_.erase(0, end + 1);
            return result;
        }
        const auto chunk = receive();
        if (!chunk) {
            return std::nullopt;
        }
        require(!chunk->empty(), "Hub closed before sending a complete ADC reply");
        pending_ += *chunk;
        require(pending_.size() <= 256 * 1024, "ADC reply exceeded its bound");
    }
}

void Peer::handshake() {
    send("HSUP ADBASE ADTIGR");
    expect_equal(line(), "ISUP ADBASE ADTIGR");
    const auto reply = line();
    require(std::regex_match(reply, std::regex(R"(ISID [A-Z2-7]{4})")), "Invalid fixture SID");
    sid = reply.substr(5);
}

std::string Peer::identity(const std::string& nick, unsigned seed) const {
    const auto [pid, cid] = identity_pair(seed);
    return "BINF " + sid + " NI" + nick + " ID" + cid + " PD" + pid + R"( I40.0.0.0 DEHello\sworld XXPrivateUnknown)";
}

std::string Peer::identify(const std::string& nick, unsigned seed) {
    handshake();
    send(identity(nick, seed));
    return line();
}

std::string Peer::challenge(const std::string& nick, unsigned seed) {
    const auto reply = identify(nick, seed);
    starts(reply, "IGPA ");
    return reply.substr(5);
}

void Peer::answer(std::string_view nonce, std::string_view secret) {
    send("HPAS " + response(nonce, secret));
}

std::string Peer::authenticate(const std::string& nick, unsigned seed, std::string_view secret) {
    answer(challenge(nick, seed), secret);
    return finish();
}

std::vector<std::string> Peer::roster() {
    std::vector<std::string> frames{line()};
    starts(frames.front(), "IINF ");
    while (!frames.back().starts_with("BINF " + sid + " ")) {
        frames.push_back(line());
        require(frames.size() < 100, "ADC roster exceeded its bound");
    }
    require(frames.size() >= 3, "Missing bot in ADC roster");
    const auto fields = split(frames[frames.size() - 2], " ");
    require(fields.size() > 2 && fields.front() == "BINF" &&
            std::ranges::find(fields, "CT23") != fields.end(), "Invalid bot in ADC roster");
    bot_sid = fields[1];
    require(bot_sid != sid, "Bot and peer share a SID");
    return frames;
}

std::vector<std::string> Peer::login(const std::string& nick, unsigned seed, const std::string& greeting,
                                     std::optional<unsigned> share) {
    handshake();
    send(identity(nick, seed) + (share ? " SS" + std::to_string(*share) : ""));
    auto frames = roster();
    if (!greeting.empty()) {
        frames.push_back(line());
        expect_equal(frames.back(), greeting);
    }
    for (const auto& frame : frames) {
        excludes(frame, {" PD", " XX"});
    }
    return frames;
}

std::string Peer::finish(const std::string& greeting) {
    auto info = roster().back();
    expect_equal(line(), greeting);
    return info;
}

void Peer::refused(std::string first, std::string_view status) {
    starts(first, status);
    starts(line(), "IQUI " + sid + " ");
    terminal(true);
}

void Peer::refused() { refused(line()); }

void Peer::terminal(bool close_notify, std::source_location where) {
    require(pending_.empty(), "Unexpected buffered ADC data before transport close", where);
    if (tls_ && !close_notify) {
        // The hub may close the transport during a controlled shutdown.
        SSL_set_options(tls_.get(), SSL_OP_IGNORE_UNEXPECTED_EOF);
    }
    const auto reply = receive();
    require(reply.has_value(), "Timed out waiting for ADC transport close", where);
    require(reply->empty(), "Unexpected ADC data before transport close", where);
    if (tls_ && close_notify) {
        expect_equal(SSL_shutdown(tls_.get()), 1);
        close();
    }
}

void Peer::silence(std::chrono::milliseconds duration) {
    expect_equal(pending_, "");
    timeout(duration);
    require(!receive().has_value(), "Unexpected ADC traffic");
    timeout(3s);
}

void Peer::close() {
    tls_.reset();
    socket_.close();
}

std::string Peer::bot_reply() { return bot_reply(line()); }

std::string Peer::bot_reply(const std::string& wire) const {
    const auto prefix = "DMSG " + bot_sid + " " + sid + " ";
    const auto suffix = " PM" + bot_sid;
    require(wire.starts_with(prefix) && wire.ends_with(suffix) && wire.size() >= prefix.size() + suffix.size(),
            "Invalid private reply from the hub bot");
    return wire.substr(prefix.size(), wire.size() - prefix.size() - suffix.size());
}

void Peer::chat(const std::string& message) {
    send("BMSG " + sid + " " + replaced(message, " ", R"(\s)"));
}

std::string Peer::command(const std::string& message) {
    chat(message);
    return message.starts_with('!') ? bot_reply() : line();
}

enum class NcdcScenario { login, kick, mute };

#ifdef DC24H_TEST_NCDC
void seed_identity(const fs::path& folder) {
    sqlite3* raw = nullptr;
    const auto status = sqlite3_open_v2((folder / "db.sqlite3").c_str(), &raw, SQLITE_OPEN_READWRITE, nullptr);
    const std::unique_ptr<sqlite3, decltype(&sqlite3_close)> database(raw, sqlite3_close);
    require(status == SQLITE_OK, "Cannot open disposable ncdc SQLite database");
    const auto [pid, cid] = identity_pair(7);
    const auto sql = "BEGIN; UPDATE vars SET value=CASE name WHEN 'pid' THEN '" + pid + "' WHEN 'cid' THEN '" +
                     cid + "' ELSE 'RegisteredADC' END WHERE hub=0 AND name IN ('pid','cid','nick'); COMMIT;";
    require(sqlite3_exec(database.get(), sql.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK &&
            sqlite3_changes(database.get()) == 3, "Cannot seed disposable ncdc identity");
}

void wait_chat(TerminalClient& client, Peer& observer, std::string_view marker, std::string_view forbidden = {}) {
    // Read without blocking terminal draining. The observer may also receive roster changes.
    observer.timeout(50ms);
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    for (;;) {
        require(std::chrono::steady_clock::now() < deadline, "Authenticated ncdc chat missing");
        client.poll();
        if (auto message = observer.try_line()) {
            if (!forbidden.empty()) {
                excludes(*message, {forbidden});
            }
            if (message->find(marker) != message->npos) {
                break;
            }
        }
    }
    observer.timeout(3s);
}

void exercise_ncdc(const Options& options, std::string_view database, const fs::path& key, NcdcScenario scenario) {
    for (const bool secure : {true, false}) {
        Config config(options, database, key, secure);
        Hub hub(options, config, true);
        const auto session = config.directory.path / "ncdc";
        {
            TerminalClient initialized(options.ncdc, session);
            initialized.quit();
        }
        seed_identity(session);
        TerminalClient client(options.ncdc, session);
        Peer observer(hub, config, false);
        observer.login("NcdcObserver", 101);

        const auto scheme = secure ? "adcs" : "adc";
        auto start = client.mark();
        client.command(std::string("/open authenticated ") + scheme + "://127.0.0.1:" +
                       std::to_string(hub.port(secure)) + "/");
        client.wait_text("password", start);
        start = client.mark();
        client.command("/password Wrong ADC password!");
        client.wait_text("authentication failed", start);
        start = client.mark();
        client.command("/reconnect");
        client.wait_text("password", start);
        client.command("/password " + password);
        client.wait([&] { return count(hub.log(), "event=login_ready") == 2; });
        client.wait_text("authentication ready.");
        starts(observer.line(), "BINF ");
        client.command("NcdcAuthenticatedChat");
        wait_chat(client, observer, "NcdcAuthenticatedChat");

        if (scenario == NcdcScenario::kick) {
            Peer moderator(hub, config, secure);
            moderator.authenticate("ModeratorADC", 12);
            start = client.mark();
            moderator.chat("+kick RegisteredADC NcdcKickNotice");
            client.wait_text("ncdckicknotice", start);
            client.wait([&] { return hub.log().find("event=kicked") != std::string::npos; });
        }
        if (scenario == NcdcScenario::mute) {
            Peer moderator(hub, config, secure);
            moderator.authenticate("ModeratorADC", 12);
            start = client.mark();
            starts(moderator.command("+mute RegisteredADC"), R"(ISTA 000 User\smuted)");
            client.command("NcdcMutedMessage");
            client.wait_text("chat is muted", start);
            start = client.mark();
            starts(moderator.command("+unmute RegisteredADC"), R"(ISTA 000 User\sunmuted)");
            client.command("NcdcUnmutedMessage");
            client.wait_text("ncdcunmutedmessage", start);
            wait_chat(client, observer, "NcdcUnmutedMessage", "NcdcMutedMessage");
        }
        client.quit();
        hub.stop();
        excludes(hub.log(), {password, "HPAS", "IGPA", "NcdcAuthenticatedChat"});
    }
}

#endif

struct Suite {
    const Options& options;
    const MariaDb& database;
    fs::path key;
};

const std::string wrong_password = "Wrong ADC password!";
constexpr std::string_view hublist_api = "/api/v1/hublist";
constexpr std::string_view profile_api = "/api/v1/hub/profile";
constexpr std::string_view webadmin_required = R"(WebAdmin\srequires\san\sauthenticated\sOwner)";
constexpr std::string_view owner_required = R"(This\scommand\srequires\san\sauthenticated\sOwner)";
constexpr std::string_view invalid_value = R"(Invalid\sWebAdmin\svalue)";

void has_field(const auto& fields, const auto& field,
               std::source_location where = std::source_location::current()) {
    require(std::ranges::find(fields, field) != fields.end(), "Missing expected field", where);
}

void absent_field(const auto& fields, const auto& field,
                  std::source_location where = std::source_location::current()) {
    require(std::ranges::find(fields, field) == fields.end(), "Found forbidden field", where);
}

void joined(Peer& observer, const Peer& peer,
            std::source_location where = std::source_location::current()) {
    starts(observer.line(), "BINF " + peer.sid + " ", where);
}
