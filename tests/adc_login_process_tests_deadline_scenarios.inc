bool contains(std::string_view text, std::string_view value) {
    return text.find(value) != text.npos;
}

std::size_t occurrences(std::string_view log, std::string_view event) {
    std::size_t count = 0;
    for (auto index = log.find(event); index != log.npos; index = log.find(event, index + event.size())) {
        ++count;
    }
    return count;
}

void expect_line(AdcPeer& peer, std::string_view expected,
                 std::source_location where = std::source_location::current()) {
    const auto actual = peer.line();
    require(actual == expected, "Expected ADC reply [" + std::string(expected) + "], received [" + actual + "]", where);
}

void expect_prefix(AdcPeer& peer, std::string_view expected,
                   std::source_location where = std::source_location::current()) {
    const auto actual = peer.line();
    require(actual.starts_with(expected),
            "Expected ADC prefix [" + std::string(expected) + "], received [" + actual + "]", where);
}

class Hub {
public:
    explicit Hub(const TestTools& tools, HubOptions options = {}) {
        const auto ini = directory_.path / "hub.ini";
        create_loopback_certificate(tools.openssl, cert_, directory_.path / "private.pem",
                                    directory_.path / "openssl.log");
        write_private_file(ini, "[network]\nlisten=127.0.0.1:0\nadcs_listen=127.0.0.1:0\nidle_timeout=" +
                                std::to_string(options.idle_timeout) + "\nmax_connections=" +
                                std::to_string(options.max_connections) + "\n"
                                "[tls]\ncertificate=certificate.pem\nprivate_key=private.pem\n"
                                "[security]\nmax_connections_per_ip=32\nmax_accepts_per_minute=256\n"
                                "max_frames_per_second=100000\n" + std::string(options.security));
        const Fd input(::open("/dev/null", O_RDONLY | O_CLOEXEC));
        const Fd output(::open(output_.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
        const Fd log(::open(log_.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
        child_ = std::make_unique<Child>(
            std::vector<std::string>{tools.hub, "--config", ini.string(), "--log-connections", "on"},
            input.get(), output.get(), log.get());

        static const std::regex adc(R"(Network listening on 127\.0\.0\.1:([0-9]+)\n)");
        static const std::regex adcs(R"(ADCS listening on 127\.0\.0\.1:([0-9]+)\n)");
        wait_for([&](const std::string& logs) {
            std::smatch plain, secure;
            if (std::regex_search(logs, plain, adc) && std::regex_search(logs, secure, adcs)) {
                plain_port_ = parse_port(plain);
                tls_port_ = parse_port(secure);
                return true;
            }
            return false;
        }, "ADC and ADCS listeners did not start");
    }

    AdcPeer peer(Transport transport = Transport::adc) const {
        if (transport == Transport::adc) {
            return AdcPeer(connect(plain_port_, 3));
        }
        auto tls = trust_loopback_certificate(cert_);
        if (transport != Transport::adcs) {
            const auto version = transport == Transport::tls12 ? TLS1_2_VERSION : TLS1_3_VERSION;
            require(SSL_CTX_set_min_proto_version(tls.get(), version) == 1 &&
                    SSL_CTX_set_max_proto_version(tls.get(), version) == 1, "Cannot pin TLS fixture version");
        }
        // The TLS 1.2 idle test requires the server's close_notify alert.
        if (transport != Transport::tls12) {
            SSL_CTX_set_options(tls.get(), SSL_OP_IGNORE_UNEXPECTED_EOF);
        }
        return AdcPeer(connect(tls_port_, 3), &tls);
    }

    AdcPeer half_open_adcs() const { return AdcPeer(connect(tls_port_, 4)); }
    pid_t pid() const { return child_->pid(); }

    void wait_for(const auto& condition, std::string_view failure) const {
        const auto deadline = Clock::now() + 5s;
        do {
            const auto logs = read_file(log_);
            require(!child_->poll(), "Fixture hub exited during test\n" + logs);
            if (condition(logs)) {
                return;
            }
            std::this_thread::sleep_for(10ms);
        } while (Clock::now() < deadline);
        throw std::runtime_error(std::string(failure) + '\n' + read_file(log_));
    }

    std::string stop() {
        const auto started = Clock::now();
        child_->signal(SIGTERM, "ADC login fixture hub");
        const auto status = child_->wait(2s, "ADC login fixture hub shutdown");
        const auto logs = read_file(log_);
        require(status == 0, "Fixture hub shutdown failed\n" + logs);
        require(Clock::now() - started < 2s, "Fixture hub shutdown exceeded two seconds");
        require(read_file(output_).empty(), "Fixture hub wrote to stdout");
        require(occurrences(logs, "Core stopped") == 1, "Expected one core shutdown");
        require(contains(logs, "Network stopped; all TCP sockets closed"), "Missing network shutdown");
        return logs;
    }

private:
    static unsigned parse_port(const std::smatch& match) {
        const auto port = std::stoul(match[1].str());
        require(port > 0 && port <= 65535, "Invalid loopback listener port");
        return static_cast<unsigned>(port);
    }

    static Fd connect(unsigned port, long seconds) {
        Fd socket(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
        require(socket.get() >= 0, "Cannot open loopback fixture socket");
        const timeval timeout{seconds, 0};
        require(::setsockopt(socket.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0 &&
                ::setsockopt(socket.get(), SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0,
                "Cannot set fixture socket timeouts");
        sockaddr_in endpoint{};
        endpoint.sin_family = AF_INET;
        endpoint.sin_port = htons(static_cast<std::uint16_t>(port));
        endpoint.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        require(::connect(socket.get(), reinterpret_cast<const sockaddr*>(&endpoint), sizeof(endpoint)) == 0,
                "Cannot connect to fixture socket");
        return socket;
    }

    const TestDirectory directory_{"dc24h-login"};
    const fs::path cert_ = directory_.path / "certificate.pem";
    const fs::path output_ = directory_.path / "hub.out";
    const fs::path log_ = directory_.path / "hub.log";
    std::unique_ptr<Child> child_;
    unsigned plain_port_ = 0;
    unsigned tls_port_ = 0;
};

void fragmented_malformed_frames(const TestTools& tools, Transport transport) {
    Hub hub(tools);
    auto receiver = hub.peer();
    receiver.login("RecoveryPeer", 61);
    auto sender = hub.peer(transport);
    sender.write_fragmented("HSUP ADwrong\nHMSG hi invalidTail\n", 3);
    sender.login("Recovered", 62, {.fragmented = true});
    expect_prefix(receiver, "BINF " + sender.sid + ' ');

    sender.send("BXYZ " + sender.sid + " unknown");
    expect_prefix(sender, "ISTA 125 ");
    const auto chat = "DMSG " + sender.sid + ' ' + receiver.sid + " Recovered";
    sender.write("BMSG " + sender.sid + " bad\\q\n" + chat + '\n');
    expect_line(receiver, chat);
    const auto reply = "DMSG " + receiver.sid + ' ' + sender.sid + " Acknowledged";
    receiver.send(reply);
    expect_line(sender, reply);
    require(contains(hub.stop(), "unknown_commands=1 invalid_frames=3"), "Incorrect parser counters");
}

void complete_frames_before_fin(const TestTools& tools, Transport transport) {
    Hub hub(tools);
    auto receiver = hub.peer();
    receiver.login("FinReceiver", 41);
    auto sender = hub.peer(transport);
    sender.login("FinSender", 42);
    expect_prefix(receiver, "BINF " + sender.sid + ' ');
    const auto extension = "BXYZ " + sender.sid + ' ' + std::string(2048, 'x') + '\n';
    const auto last = "DMSG " + sender.sid + ' ' + receiver.sid + " BeforeFin";
    std::string payload;
    for (unsigned index = 0; index < 40; ++index) {
        payload += extension;
    }
    // The final message follows several transport read turns.
    sender.write(payload + last + '\n');
    require(::shutdown(sender.socket(), SHUT_WR) == 0, "Cannot send TCP FIN");
    expect_line(receiver, last);
    expect_line(receiver, "IQUI " + sender.sid);
    require(contains(hub.stop(), "unknown_commands=40"), "Missing frames before TCP FIN");
}

void adcs_idle_deadline(const TestTools& tools) {
    Hub hub(tools, {.idle_timeout = 2});
    auto quiet = hub.peer(Transport::tls12);
    quiet.login("IdleQuiet", 40);
    auto active = hub.peer(Transport::adcs);
    active.login("IdleActive", 41);
    expect_prefix(quiet, "BINF " + active.sid + ' ');
    for (unsigned index = 0; index < 6; ++index) {
        active.send("");
        std::this_thread::sleep_for(400ms);
    }
    const std::string message = R"(Idle\sconnection\stimed\sout)";
    expect_line(quiet, "ISTA 230 " + message);
    expect_line(quiet, "IQUI " + quiet.sid + " MS" + message);
    quiet.expect_eof();
    // The observer receives IQUI after the quiet peer completes the TLS close.
    quiet.finish_tls();
    expect_line(active, "IQUI " + quiet.sid);

    std::this_thread::sleep_for(1s);
    const auto search = "BSCH " + active.sid + " ANneedle";
    active.send(search);
    expect_line(active, search);
    std::this_thread::sleep_for(1s);
    const auto chat = "BMSG " + active.sid + " StillActive";
    active.send(chat);
    expect_line(active, chat);
    const auto logs = hub.stop();
    require(contains(logs, "keepalives=6"), "Incorrect keepalive count");
    require(occurrences(logs, "event=idle_timeout") == 1, "Expected one idle timeout");
}

void outbound_activity_keeps_readers_connected(const TestTools& tools) {
    Hub hub(tools, {.idle_timeout = 2});
    std::vector<AdcPeer> peers;
    for (const auto transport : {Transport::adc, Transport::adcs, Transport::adc}) {
        const auto index = peers.size();
        auto peer = hub.peer(transport);
        peer.login("IdleReader" + std::to_string(index), 50 + static_cast<unsigned>(index));
        for (auto& observer : peers) {
            expect_prefix(observer, "BINF " + peer.sid + ' ');
        }
        peers.push_back(std::move(peer));
    }

    auto& sender = peers.back();
    for (unsigned index = 0; index < 8; ++index) {
        std::this_thread::sleep_for(350ms);
        const auto frame = "BMSG " + sender.sid + " Message" + std::to_string(index);
        sender.send(frame);
        for (auto& peer : peers) {
            expect_line(peer, frame);
        }
    }

    auto& secure = peers[1];
    const auto frame = "BMSG " + secure.sid + " StillConnected";
    secure.send(frame);
    for (auto& peer : peers) {
        expect_line(peer, frame);
    }
    require(!contains(hub.stop(), "event=idle_timeout"), "Active readers timed out");
}

void idle_off_preserves_other_deadlines(const TestTools& tools) {
    Hub hub(tools, {.idle_timeout = 0, .max_connections = 3,
                    .security = "tls_handshake_timeout=1\nlogin_timeout=2\npartial_frame_timeout=1\n"});
    auto ready = hub.peer(Transport::adcs);
    ready.login("IdleOffReady", 42);
    auto half_open = hub.half_open_adcs();
    auto pending = hub.peer(Transport::adcs);
    pending.handshake();
    auto overflow = hub.peer();
    overflow.expect_eof();
    half_open.expect_eof();
    expect_line(pending, R"(ISTA 240 Login\stimed\sout)");
    expect_prefix(pending, "IQUI " + pending.sid);
    pending.expect_eof();

    const auto chat = "BMSG " + ready.sid + " StillConnected";
    ready.send(chat);
    expect_line(ready, chat);
    ready.write("BSCH ");
    expect_line(ready, R"(ISTA 240 Incomplete\sframe\stimed\sout)");
    expect_prefix(ready, "IQUI " + ready.sid);
    ready.expect_eof();

    const auto logs = hub.stop();
    for (const auto* event : {"event=handshake_timeout", "event=login_timeout", "event=partial_frame_timeout"}) {
        require(occurrences(logs, event) == 1, "Incorrect event count for " + std::string(event));
    }
    require(contains(logs, "Network connection limit reached"), "Missing capacity rejection");
    require(!contains(logs, "event=idle_timeout"), "Idle timeout fired while disabled");
}
