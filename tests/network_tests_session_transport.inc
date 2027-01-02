void exceptional_session_cleanup(dc24h::logging::Logger& logger) {
    FaultFixture fixture{.fault = Fault::none};
    std::atomic<bool> fail_reactor{};
    dc24h::network::Options options;
    options.listeners = {{"127.0.0.1", 0}};
    options.current_hub_profile = [&]() -> std::shared_ptr<const dc24h::hub::Profile> {
        if (fail_reactor) { throw std::runtime_error("Reactor fixture failure"); }
        return {};
    };
    dc24h::network::TcpServer server(logger, options);
    std::exception_ptr error;
    auto worker = run_with_faults(server, fixture, error);
    wait_for([&] { return server.listeners_ready(); }, "Cleanup fixture listener never became ready");
    const LoopbackClient ready(fixture.addresses[0]);
    const LoopbackClient negotiating(fixture.addresses[0]);
    const auto sid = ready.negotiate();
    const dc24h::adc::TigerDigest pid{};
    const auto digest = dc24h::adc::tiger192(pid);
    require(digest.has_value(), "Cannot prepare fixture identity");
    ready.write("BINF " + sid + " NICleanup ID" + dc24h::adc::tiger_base32(*digest) +
                " PD" + dc24h::adc::tiger_base32(pid) + "\n");
    wait_for([&] { return server.presence().count == 1 && server.statistics().sessions_negotiating == 1; },
             "Live ready and negotiating sessions were not published");

    fail_reactor = true;
    wait_for([&] { return !server.listeners_ready(); }, "Reactor did not exit after the fixture error");
    worker.join();
    bool expected_error = false;
    try { if (error) { std::rethrow_exception(error); } }
    catch (const std::runtime_error& failure) { expected_error = std::string_view(failure.what()) == "Reactor fixture failure"; }
    require(expected_error, "Reactor did not preserve the original error");
    const auto stopped = server.statistics();
    require(stopped.active == 0 && stopped.closed == 2 && stopped.sessions_created == 2 &&
            stopped.sessions_completed == 2 && stopped.successful_logins == 1,
            "Exceptional exit skipped managed session completion");
    require(stopped.sessions_accepted == 0 && stopped.sessions_negotiating == 0 && stopped.sessions_identified == 0 &&
            stopped.sessions_ready == 0 && stopped.sessions_closing == 0 && stopped.sessions_closed == 0 &&
            stopped.online_users == 0 && server.presence().count == 0, "Exceptional exit left live sessions published");
    negotiating.expect_closed();
    (void)ready.drain();
}

void apply_live_preferences_before_input(dc24h::logging::Logger& logger) {
    using dc24h::network::LiveSettings;
    using dc24h::network::TcpServer;
    FaultFixture fixture{.fault = Fault::none};
    dc24h::network::Options options;
    options.listeners = {{"127.0.0.1", 0}};
    options.chat.welcome_enabled = true;
    options.chat.welcome_message = "previous-welcome";
    auto active = std::make_shared<const LiveSettings>(options.idle_timeout, options.chat);
    auto updated_chat = options.chat;
    updated_chat.welcome_message = "updated-welcome";
    const auto updated = std::make_shared<const LiveSettings>(options.idle_timeout, updated_chat);
    std::atomic<bool> publish_on_read{};
    options.current_live_settings = [&] { return active; };
    fixture.after_wait = [&](std::span<const epoll_event> events) {
        // Simulate the worker publishing preferences while epoll is waking
        // for the next client input. Tokens 0 and 1 belong to the wakeup and listener.
        if (std::ranges::any_of(events, [](const epoll_event& event) {
                return event.data.u64 > 1 && (event.events & EPOLLIN) != 0;
            }) && publish_on_read.exchange(false)) {
            active = updated;
        }
    };
    TcpServer server(logger, options);
    std::exception_ptr error;
    auto worker = run_with_faults(server, fixture, error);
    wait_for([&] { return server.listeners_ready(); }, "Live preferences fixture never became ready");
    const LoopbackClient client(fixture.addresses[0]);
    const auto sid = client.negotiate();
    const dc24h::adc::TigerDigest pid{};
    const auto digest = dc24h::adc::tiger192(pid);
    require(digest.has_value(), "Cannot prepare live preferences fixture identity");
    publish_on_read = true;
    client.write("BINF " + sid + " NIPreferences ID" + dc24h::adc::tiger_base32(*digest) +
                 " PD" + dc24h::adc::tiger_base32(pid) + "\n");
    client.finish_writing();
    const auto welcome = client.drain();
    server.request_stop();
    worker.join();
    if (error) { std::rethrow_exception(error); }
    require(!publish_on_read && welcome.find("IMSG updated-welcome\n") != welcome.npos &&
            welcome.find("previous-welcome") == welcome.npos,
            "Login greeting used preferences older than the first input");
}

void moderation_deadline_and_recovery(dc24h::logging::Logger& logger) {
    FaultFixture fixture{.fault = Fault::moderation};
    dc24h::network::Options options;
    options.listeners = {{"127.0.0.1", 0}};
    dc24h::network::TcpServer server(logger, options);
    std::promise<void> resume;
    auto gate = resume.get_future();
    bool hold_first_request = true;
    bool late_action = false;
    fixture.after_wait = [&](std::span<const epoll_event> events) {
        if (!hold_first_request ||
            std::ranges::none_of(events, [](const epoll_event& event) { return event.data.u64 == 0; })) { return; }
        hold_first_request = false;
        fixture.waiting_for_moderation = false;
        require(gate.wait_for(5s) == std::future_status::ready, "Moderation caller missed its deadline");
    };

    std::exception_ptr error;
    auto worker = run_with_faults(server, fixture, error);
    wait_for([&] { return fixture.waiting_for_moderation.load(); }, "Moderation reactor never became ready");
    const auto started = std::chrono::steady_clock::now();
    const bool completed = server.run_moderation([&](dc24h::adc::LoginHub&) { late_action = true; });
    const auto elapsed = std::chrono::steady_clock::now() - started;
    resume.set_value();
    wait_for([&] { return fixture.waiting_for_moderation.load(); }, "Moderation reactor did not resume");
    const bool failed = server.run_moderation([](dc24h::adc::LoginHub&) { throw std::runtime_error("fixture"); });
    std::thread::id owner;
    const bool recovered = server.run_moderation([&](dc24h::adc::LoginHub&) { owner = std::this_thread::get_id(); });
    const auto expected = worker.get_id();
    server.request_stop();
    worker.join();
    if (error) { std::rethrow_exception(error); }
    require(!completed && elapsed >= 1s && !late_action, "Expired moderation request ran or returned too early");
    require(!failed && recovered && owner == expected, "Moderation did not recover on the reactor thread");
}

void cancel_moderation_before_draining(dc24h::logging::Logger& logger, bool reactor_failure) {
    FaultFixture fixture{.fault = Fault::moderation};
    dc24h::network::Options options;
    options.listeners = {{"127.0.0.1", 0}};
    dc24h::network::TcpServer server(logger, options);
    fixture.after_wait = [&](std::span<const epoll_event> events) {
        if (std::ranges::none_of(events, [](const epoll_event& event) { return event.data.u64 == 0; })) { return; }
        if (reactor_failure) { throw std::runtime_error("Moderation fixture reactor failure"); }
        server.request_stop();
    };

    std::promise<bool> completion;
    auto result = completion.get_future();
    bool cancelled_before_drain = false;
    bool action_run = false;
    std::exception_ptr error;
    auto worker = run_with_faults(server, fixture, error, [&] {
        // Real draining callbacks may wait for a worker's pending live request.
        cancelled_before_drain = result.wait_for(1s) == std::future_status::ready;
    });
    wait_for([&] { return fixture.waiting_for_moderation.load(); }, "Moderation fixture never entered epoll");
    std::jthread request([&] {
        completion.set_value(server.run_moderation([&](dc24h::adc::LoginHub&) { action_run = true; }));
    });
    request.join();
    server.request_stop();
    worker.join();
    bool expected_error = false;
    try { if (error) { std::rethrow_exception(error); } }
    catch (const std::runtime_error& failure) {
        expected_error = std::string_view(failure.what()) == "Moderation fixture reactor failure";
    }
    require(reactor_failure ? expected_error : !error, "Unexpected moderation fixture shutdown result");
    require(cancelled_before_drain && !result.get() && !action_run,
            "Shutdown entered the draining callback with a pending moderation request");
}

void fatal_admission_accounting(dc24h::logging::Logger& logger) {
    FaultFixture fixture{.fault = Fault::fatal_watch};
    dc24h::network::Options options;
    options.listeners = {{"127.0.0.1", 0}, {"127.0.0.1", 0}};
    dc24h::network::TcpServer server(logger, options);
    std::exception_ptr error;
    auto worker = run_with_faults(server, fixture, error);
    wait_for([&] { return server.listeners_ready(); }, "Fatal admission fixture never became ready");
    const LoopbackClient existing(fixture.addresses[0]);
    existing.negotiate();
    fixture.armed = true;
    const LoopbackClient rejected(fixture.addresses[0]);
    rejected.expect_closed();
    wait_for([&] { return !server.listeners_started(); }, "Fatal admission did not stop the reactor");
    worker.join();

    bool expected_error = false;
    try { if (error) { std::rethrow_exception(error); } }
    catch (const std::system_error& failure) { expected_error = failure.code().value() == EINVAL; }
    require(expected_error, "Fatal admission did not preserve the watch error");
    const auto stopped = server.statistics();
    require(stopped.active == 0 && stopped.accepted == 1 && stopped.closed == 1 && stopped.rejected == 1 &&
            stopped.sessions_created == 1 && stopped.sessions_completed == 1,
            "Fatal admission did not count the rejected socket separately from the admitted socket");
    existing.expect_closed();
}

void ipv6_prefix_quota(dc24h::logging::Logger& logger) {
    if (!ipv6_available()) { return; }
    FaultFixture fixture{.fault = Fault::none};
    dc24h::network::Options options;
    options.listeners = {{"::1", 0}, {"127.0.0.1", 0}};
    options.security.ipv6_64.pending = 1;
    dc24h::network::TcpServer server(logger, options);
    std::exception_ptr error;
    auto worker = run_with_faults(server, fixture, error);
    wait_for([&] { return server.listeners_ready(); }, "IPv6 fixture listeners never became ready");
    {
        const LoopbackClient first(fixture.addresses[0]);
        first.negotiate();
        const LoopbackClient second(fixture.addresses[0]);
        second.expect_closed();
        const LoopbackClient ipv4(fixture.addresses[1]);
        ipv4.negotiate();
        const auto snapshot = server.statistics();
        require(snapshot.accepted == 2 && snapshot.security_rejected == 1 &&
                snapshot.transport_security.tracked_ipv6_64 == 1, "IPv6 quota was applied to the wrong peers");
    }
    wait_for([&] { return server.statistics().active == 0; }, "IPv6 fixture did not release its slots");
    const LoopbackClient recovered(fixture.addresses[0]);
    recovered.negotiate();
    server.request_stop();
    worker.join();
    if (error) { std::rethrow_exception(error); }
}

void parser() {
    const auto v4 = dc24h::network::parse_endpoint("127.0.0.1:65535");
    require(v4.address == "127.0.0.1" && v4.port == 65535, "IPv4 parse failed");
    const auto v6 = dc24h::network::parse_endpoint("[::1]:0");
    require(v6.address == "::1" && v6.port == 0, "IPv6 parse failed");
    for (const auto* input : {"", "127.0.0.1", ":1", "localhost:1", "[::1]", "::1:1",
                              "[127.0.0.1]:1", "[::1]:65536", "127.0.0.1:-1",
                              "127.0.0.1:+1", "127.0.0.1:", "127.0.0.1:1x",
                              "127.0.0.1:999999999999999", "[::1]: 1", "[::1]:1:2"}) {
        invalid([&] { (void)dc24h::network::parse_endpoint(input); });
    }
}

void limits(dc24h::logging::Logger& logger) {
    using dc24h::network::Options;
    std::vector<Options> bad(12);
    bad[0].listeners.clear();
    bad[1].listeners.resize(17, {"127.0.0.1", 0});
    bad[2].max_connections = 0;
    bad[3].max_connections = 65536;
    bad[4].idle_timeout = std::chrono::seconds(-1);
    bad[5].idle_timeout = std::chrono::seconds(86401);
    bad[6].listeners = {{"not-an-address", 0}};
    bad[7].listeners = {{std::string("127.0.0.1\0junk", 14), 0}};
    bad[8].users.max_sessions=0;
    bad[9].users.max_sessions=65536;
    bad[10].users.max_users=0;
    bad[11].users.max_users=65536;
    for (const auto& options : bad) {
        invalid([&] { dc24h::network::TcpServer network(logger, options); });
    }
}

int option_value(int fd, int level, int name) {
    int value = 0;
    socklen_t size = sizeof(value);
    require(::getsockopt(fd, level, name, &value, &size) == 0 && size == sizeof(value), "getsockopt failed");
    return value;
}

void tcp_protection() {
    require(dc24h::network::listen_backlog == 128, "Listen backlog drifted");
    require(dc24h::network::socket_buffer_bytes == 65536, "Socket buffer drifted");
    require(dc24h::network::tcp_user_timeout == std::chrono::seconds(120), "TCP user timeout drifted");
    require(dc24h::network::default_idle_timeout == std::chrono::seconds(600), "Application idle default drifted");
    require(dc24h::network::read_buffer_bytes == 8192, "Read buffer drifted");
    require(!dc24h::network::protect_tcp_socket(-1, std::chrono::milliseconds(1000)), "Bad descriptor accepted");
    require(!dc24h::network::protect_tcp_socket(0, std::chrono::milliseconds(0)), "Zero timeout accepted");
    const int listener = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    require(listener >= 0, "Cannot create TCP listener");
    struct ListenerCleanup { int fd; ~ListenerCleanup() { ::close(fd); } } listener_cleanup{listener};
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    require(::bind(listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0, "Cannot bind TCP fixture");
    require(::listen(listener, dc24h::network::listen_backlog) == 0, "Cannot listen on TCP fixture");
    socklen_t size = sizeof(address);
    require(::getsockname(listener, reinterpret_cast<sockaddr*>(&address), &size) == 0, "Cannot read fixture port");
    const int client = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    require(client >= 0, "Cannot create TCP client");
    struct ClientCleanup { int fd; ~ClientCleanup() { ::close(fd); } } client_cleanup{client};
    require(::connect(client, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0, "Cannot connect TCP fixture");
    const int accepted = ::accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);
    require(accepted >= 0, "Cannot accept TCP fixture");
    struct AcceptedCleanup { int fd; ~AcceptedCleanup() { ::close(fd); } } accepted_cleanup{accepted};
    require(dc24h::network::protect_tcp_socket(accepted, std::chrono::milliseconds(1500)), "TCP protection failed");
    const int receive = option_value(accepted, SOL_SOCKET, SO_RCVBUF);
    const int send = option_value(accepted, SOL_SOCKET, SO_SNDBUF);
    require(receive >= dc24h::network::socket_buffer_bytes && receive <= dc24h::network::socket_buffer_bytes * 2,
            "Receive buffer outside the requested cap");
    require(send >= dc24h::network::socket_buffer_bytes && send <= dc24h::network::socket_buffer_bytes * 2,
            "Send buffer outside the requested cap");
    require(option_value(accepted, IPPROTO_TCP, TCP_USER_TIMEOUT) == 1500, "TCP user timeout was not applied");
}

void half_close_interest() {
    using dc24h::network::ClientInterest;
    ClientInterest interest;
    require(interest.mask(false, true) == (EPOLLOUT | EPOLLRDHUP), "First FIN must still be observed in write phases");
    require(ClientInterest::ready(EPOLLRDHUP, false), "RDHUP alone must drive a TLS WANT_READ");
    require(!ClientInterest::ready(EPOLLRDHUP, true), "RDHUP alone cannot satisfy a TLS WANT_WRITE");
    require(ClientInterest::ready(EPOLLHUP, false), "HUP must allow reads to drain before closing");
    require(!ClientInterest::ready(EPOLLHUP, true), "HUP alone cannot satisfy a TLS WANT_WRITE");
    std::array<int, 2> peers{};
    require(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, peers.data()) == 0, "Cannot create FIN fixture");
    struct ClosePair { std::array<int, 2> sockets; ~ClosePair() { for (const int fd : sockets) { ::close(fd); } } } close_pair{peers};
    const int epoll = ::epoll_create1(EPOLL_CLOEXEC);
    require(epoll >= 0, "Cannot create FIN epoll fixture");
    struct CloseEpoll { int fd; ~CloseEpoll() { ::close(fd); } } close_epoll{epoll};
    epoll_event event{};
    event.events = interest.mask(false, false);
    require(::epoll_ctl(epoll, EPOLL_CTL_ADD, peers[0], &event) == 0, "Cannot register FIN fixture");
    char byte = 'x';
    require(::send(peers[1], &byte, 1, MSG_NOSIGNAL) == 1 && ::shutdown(peers[1], SHUT_WR) == 0, "Cannot deliver FIN fixture input");
    for (int wait = 0; wait < 2; ++wait) {
        require(::epoll_wait(epoll, &event, 1, 0) == 1 && event.events == EPOLLRDHUP, "RDHUP did not persist across waits");
    }
    interest.observe(event.events);
    require(interest.mask(false, true) == EPOLLOUT, "Terminal write still wakes on a persistent RDHUP");
    require(interest.mask(true, false) == EPOLLIN, "Unconsumed data before FIN still requires read readiness");
    event.events = interest.mask(false, false);
    require(::epoll_ctl(epoll, EPOLL_CTL_MOD, peers[0], &event) == 0 && ::epoll_wait(epoll, &event, 1, 0) == 0,
            "Write-only state still wakes on the observed FIN");
    event.events = interest.mask(true, false);
    require(::epoll_ctl(epoll, EPOLL_CTL_MOD, peers[0], &event) == 0 && ::epoll_wait(epoll, &event, 1, 0) == 1 &&
            event.events == EPOLLIN && ::recv(peers[0], &byte, 1, 0) == 1 && byte == 'x' && ::recv(peers[0], &byte, 1, 0) == 0,
            "Removing RDHUP suppressed data or EOF");
}
