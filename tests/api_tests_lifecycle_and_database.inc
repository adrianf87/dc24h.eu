void lifecycle() {
    char name[] = "/tmp/dc24h-api-unit-XXXXXX";
    require(::mkdtemp(name) != nullptr);
    const auto dir = std::filesystem::path(name);
    struct Cleanup { std::filesystem::path dir; ~Cleanup() { std::filesystem::remove_all(dir); } } cleanup{dir};
    const auto token = dir / "admin.token";
    { std::ofstream stream(token); stream << std::string(64, 'a') << '\n'; }
    require(::chmod(token.c_str(), 0600) == 0);
    Options options{true, (dir / "admin.sock").string(), token.string(), 16, 1};
    validate(options);
    for (const auto n : {0U, 129U}) { auto bad = options; bad.max_connections = n; rejects([&] { validate(bad); }); }
    for (const auto n : {0U, 31U}) { auto bad = options; bad.request_timeout = n; rejects([&] { validate(bad); }); }
    { auto bad = options; bad.socket_path = "relative.sock"; rejects([&] { validate(bad); }); }
    dc24h::logging::Logger logger;
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, options.socket_path.c_str(), options.socket_path.size() + 1);
    const auto connect = [&] {
        dc24h::storage::FileDescriptor peer(::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
        require(bool(peer));
        const timeval timeout{3, 0};
        require(::setsockopt(peer.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
        require(::connect(peer.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0);
        return peer;
    };
    const auto send_request = [](int peer, std::string_view path) {
        const auto wire = "GET " + std::string(path) + " HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer " +
            std::string(64, 'a') + "\r\n\r\n";
        require(::send(peer, wire.data(), wire.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(wire.size()));
    };
    const auto read_reply = [](int peer) {
        std::string reply;
        std::array<char, 512> bytes{};
        for (ssize_t received; (received = ::recv(peer, bytes.data(), bytes.size(), 0)) > 0;) {
            reply.append(bytes.data(), static_cast<std::size_t>(received));
        }
        return reply;
    };
    constexpr std::int64_t sample_time = 1'700'000'000'000;
    std::atomic<int> readiness{};
    const auto status = [&] {
        const auto stage = readiness.load();
        Snapshot state;
        state.core_running = state.listeners_started = stage != 0;
        state.listeners_ready = stage == 1 || stage == 3;
        state.accept_cooldown = stage == 2;
        state.accept_pauses = stage >= 2 ? 1 : 0;
        if (stage != 0) {
            state.observed_unix_ms = sample_time;
            state.observed_at = std::chrono::steady_clock::now() - std::chrono::seconds(2);
            state.observed_uptime_ms = 1250;
        }
        if (stage == 2) {
            state.search.values[6] = std::numeric_limits<std::uint64_t>::max();
            state.search.values[7] = 9'007'199'254'740'991;
            state.search.values[8] = 9'007'199'254'740'992;
        }
        return state;
    };
    {
        Server never_started(logger, options, status, [] {});
        require(!std::filesystem::exists(options.socket_path));
    }
    {
        Server server(logger, options, status, [] {});
        server.start();
        struct stat state{};
        require(::lstat(options.socket_path.c_str(), &state) == 0 && S_ISSOCK(state.st_mode));
        require((state.st_mode & 0777) == 0600);
        rejects([&] { server.start(); });
        const auto request = [&](std::string_view path) {
            const auto peer = connect();
            send_request(peer.get(), path);
            return read_reply(peer.get());
        };
        require(request("/api/v1/ready").find("{\"error\":\"not_ready\"}") != std::string::npos);
        const auto starting = request("/api/v1/status");
        require(starting.starts_with("HTTP/1.1 200 "));
        require(starting.find("\"observation\":") == std::string::npos);
        require(starting.find("\"observation_age_ms\":") == std::string::npos);
        require(starting.find("\"observation_uptime_ms\":") == std::string::npos);
        require(starting.find("\"statistics_exact\":") == std::string::npos);
        readiness = 1;
        require(request("/api/v1/ready").starts_with("HTTP/1.1 200 "));
        readiness = 2;
        require(request("/api/v1/ready").starts_with("HTTP/1.1 503 "));
        require(request("/api/v1/health").starts_with("HTTP/1.1 200 "));
        const auto cooldown = request("/api/v1/status");
        require(cooldown.find("\"observed_unix_ms\":" + std::to_string(sample_time)) != std::string::npos);
        require(cooldown.find("\"observation_uptime_ms\":1250") != std::string::npos);
        require(cooldown.find("\"query_queued\":18446744073709551615") != std::string::npos);
        require(cooldown.find("\"statistics_exact\":{\"query_queued\":\"18446744073709551615\","
                              "\"query_refused\":\"9007199254740992\"}") != std::string::npos);
        const auto age = cooldown.find("\"observation_age_ms\":");
        require(age != std::string::npos);
        require(std::stoull(cooldown.substr(age + std::string_view("\"observation_age_ms\":").size())) >= 2000);
        require(cooldown.find("\"listeners_started\":true,\"accepting\":false,\"accept_cooldown\":true,") != std::string::npos);
        require(cooldown.find("\"accept_pauses\":1") != std::string::npos);
        readiness = 3;
        require(request("/api/v1/ready").starts_with("HTTP/1.1 200 "));
        Server rival(logger, options, status, [] {});
        rejects([&] { rival.start(); });
        require(std::filesystem::exists(options.socket_path));
    }
    require(!std::filesystem::exists(options.socket_path));
    {
        std::stop_source shutdown;
        std::atomic<unsigned> directory_reads{};
        Server server(logger, options, status, [] {}, {}, [&] {
            if (++directory_reads == 2) { shutdown.request_stop(); }
            return dc24h::users::PresenceDirectory{};
        }, {}, {}, {}, {}, {}, shutdown.get_token());
        server.start();
        const auto request_users = [&] {
            const auto peer = connect();
            send_request(peer.get(), "/api/v1/users");
            return read_reply(peer.get());
        };
        require(request_users().starts_with("HTTP/1.1 200 "));
        for (int attempt = 0; attempt < 2; ++attempt) {
            const auto reply = request_users();
            require(reply.starts_with("HTTP/1.1 503 "));
            require(reply.ends_with("{\"error\":\"shutting_down\"}\n"));
        }
        require(directory_reads.load() == 2);
    }
    {
        using namespace std::chrono_literals;
        auto slow_options = options;
        slow_options.request_timeout = 3;
        std::promise<void> handler_entered;
        auto entered = handler_entered.get_future();
        Server server(logger, slow_options, [&] {
            handler_entered.set_value();
            std::this_thread::sleep_for(650ms);
            return Snapshot{};
        }, [] {});
        server.start();
        // The worker accepts this peer first. Its headers arrive while
        // the second peer's authenticated handler is occupying the worker.
        const auto waiting = connect();
        const auto busy = connect();
        send_request(busy.get(), "/api/v1/status");
        require(entered.wait_for(2s) == std::future_status::ready);
        send_request(waiting.get(), "/api/v1/health");
        require(read_reply(busy.get()).starts_with("HTTP/1.1 200 "));
        require(read_reply(waiting.get()).starts_with("HTTP/1.1 200 "));
    }
    {
        using namespace std::chrono_literals;
        auto concurrent_options = options;
        concurrent_options.request_timeout = 5;
        std::promise<void> initial_entered, release_initial, slow_entered, release_slow;
        auto initial_started = initial_entered.get_future();
        auto initial_release = release_initial.get_future();
        auto slow_started = slow_entered.get_future();
        auto slow_release = release_slow.get_future();
        unsigned observations{};
        Server server(logger, concurrent_options, [&] {
            if (++observations == 1) {
                initial_entered.set_value();
                initial_release.wait_for(5s);
            } else {
                slow_entered.set_value();
                slow_release.wait_for(5s);
            }
            return Snapshot{};
        }, [] {});
        server.start();
        const auto slow = connect();
        const auto fast = connect();
        const auto initial = connect();
        send_request(initial.get(), "/api/v1/status");
        require(initial_started.wait_for(2s) == std::future_status::ready);
        // Both client requests become readable while the status handler is busy.
        send_request(slow.get(), "/api/v1/ready");
        send_request(fast.get(), "/api/v1/health");
        release_initial.set_value();
        require(slow_started.wait_for(2s) == std::future_status::ready);
        std::array<char, 512> bytes{};
        const auto received = ::recv(fast.get(), bytes.data(), bytes.size(), MSG_DONTWAIT);
        release_slow.set_value();
        require(received > 0);
        const auto reply = std::string(bytes.data(), static_cast<std::size_t>(received)) + read_reply(fast.get());
        require(reply.starts_with("HTTP/1.1 200 ") && reply.ends_with("{\"status\":\"ok\"}\n"));
        require(read_reply(slow.get()).starts_with("HTTP/1.1 503 "));
    }
    // Shutdown must preserve a replacement at the same pathname.
    {
        Server server(logger, options, status, [] {}); server.start();
        std::filesystem::rename(options.socket_path, dir / "moved.sock");
        { std::ofstream replacement(options.socket_path); replacement << "KEEP"; }
    }
    require(std::filesystem::is_regular_file(options.socket_path));
    std::filesystem::remove(options.socket_path);
    // The standalone maintenance service can opt out of automatic recovery.
    std::atomic<bool> stopped{false};
    {
        Server server(logger, options, []() -> Snapshot { throw std::runtime_error("PRIVATE_CALLBACK"); },
                      [&] { stopped.store(true); });
        server.start();
        const auto peer = connect();
        send_request(peer.get(), "/api/v1/status");
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (!stopped.load() && std::chrono::steady_clock::now() < deadline) { std::this_thread::sleep_for(std::chrono::milliseconds(10)); }
        require(server.failed() && stopped.load());
    }
    require(!std::filesystem::exists(options.socket_path));
}
void database_observations() {
    using namespace std::chrono_literals;
    const auto startup = std::chrono::system_clock::time_point{100s};
    const auto elapsed = std::chrono::steady_clock::time_point{16s};
    DatabaseObservation database{true, startup};
    require(!database.ban_scheduler.checked_at && !database.ban_scheduler.last_success_at);
    require(!database.ban_scheduler_wait);

    const auto success = startup + 1s;
    const auto first = database.record(true, true, success);
    require(!first.reachability && !first.scheduler);
    require(database.ban_scheduler.checked_at == success && database.ban_scheduler.last_success_at == success);

    const auto busy = startup + 2s;
    const auto deferred = database.record(true, std::nullopt, busy, elapsed);
    require(!deferred.reachability && !deferred.scheduler && database.checked_at == busy);
    require(database.ban_scheduler.checked_at == success && database.ban_scheduler_wait);
    require(database.ban_scheduler_wait->since == busy && database.ban_scheduler_wait->started == elapsed);
    // A wall-clock correction must preserve the initial UTC and monotonic observations.
    require(!database.record(true, std::nullopt, busy - 2s, elapsed + 1s).scheduler);
    require(database.ban_scheduler_wait && database.ban_scheduler_wait->since == busy &&
        database.ban_scheduler_wait->started == elapsed);

    // Polls use wall time, which can move backward between checks.
    const auto failure = startup - 2s;
    const auto down = database.record(true, false, failure);
    require(!down.reachability && down.scheduler && !database.ban_scheduler.healthy);
    require(!database.ban_scheduler_wait);
    require(database.ban_scheduler.checked_at == failure && database.ban_scheduler.last_success_at == success);
    require(!database.record(true, false, failure + 1s).scheduler);

    const auto recovery = startup - 500ms;
    const auto up = database.record(true, true, recovery);
    require(!up.reachability && up.scheduler && database.ban_scheduler.healthy);
    require(database.ban_scheduler.checked_at == recovery && database.ban_scheduler.last_success_at == recovery);

    PolicyRefreshObservation account;
    require(account.record(false, failure) && !account.last_success_at);
    require(account.record(true, recovery) && account.last_success_at == recovery);
}
