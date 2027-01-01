void full_hublist(const Programs& programs) {
    Fixture fx(programs, "[hublist]\nsettings_file=hublist.ini\n");
    std::string settings = "[hublist]\nenabled=off\nmax_entries=50\n[hublist.entries]\n";
    for (int slot = 1; slot <= 50; ++slot) {
        const auto prefix = "https://registry" + std::to_string(slot) + ".example.test/";
        settings += std::to_string(slot) + " = " + prefix + std::string(256 - prefix.size() - 5, 'x') + " 2501\n";
    }
    write_private_file(fx.folder / "hublist.ini", settings);
    fx.start();
    auto snapshot = fx.get(hublist_route, true, 200, 65536);
    require(snapshot.at("entries").size() == 50 && snapshot.at("targets").size() == 50);
    Json attempts = Json::array();
    for (const auto& target : snapshot.at("targets")) {
        require(target.get_ref<const std::string&>().size() == 256);
        attempts.push_back({{"target", target}, {"outcome", "protocol_error"}});
    }
    snapshot["registration"] = {{"attempted_at", 1}, {"attempts", attempts}};
    require(snapshot.dump().size() < 65536);
}

void expect_keys(const Json& value, std::initializer_list<const char*> keys) {
    require(value.is_object() && value.size() == keys.size(), "Unexpected JSON field count");
    for (const auto* key : keys) {
        require(value.contains(key), "Missing JSON field " + std::string(key));
    }
}

void counters(const Programs& programs) {
    Fixture fx(programs);
    fx.start({"--log-connections", "on"});
    constexpr auto private_route = "/private-route";
    require(fs::status(fx.api.endpoint).permissions() == (fs::perms::owner_read | fs::perms::owner_write));
    const auto unauthenticated = fx.decode(fx.request({.auth = false}), 401);
    require(unauthenticated.headers.contains("www-authenticate") &&
            Json::parse(unauthenticated.body) == Json{{"error", "unauthorized"}});
    const auto wrong_token = "Authorization: Bearer " + std::string(64, '0') + "\r\n";
    fx.decode(fx.request({.auth = false, .headers = wrong_token}), 401);
    fx.decode(fx.request({.method = "POST", .target = private_route, .auth = false}), 401);
    fx.get(private_route, true, 404);
    require(fx.decode(fx.request({.method = "POST"}), 405).headers.at("allow") == "GET");
    fx.decode(fx.request({.method = "HEAD"}), 405, true);
    require(Json::parse(fx.decode(fx.request({.target = health_route, .fragmented = true})).body) ==
            Json{{"status", "ok"}});

    constexpr auto ready = "/api/v1/ready";
    const auto deadline = std::chrono::steady_clock::now() + 3s;
    for (;;) {
        const auto reply = fx.request({.target = ready});
        if (!reply.starts_with("HTTP/1.1 503 ") || std::chrono::steady_clock::now() >= deadline) {
            require(Json::parse(fx.decode(reply).body) == Json{{"status", "ready"}});
            break;
        }
        std::this_thread::sleep_for(10ms);
    }
    fx.get(ready, false, 401);
    fx.decode(fx.request({.method = "POST", .target = ready}), 405);

    // The status polls below can already have established a CPU observation window.
    const auto initial_monitoring = fx.status().at("monitoring");
    require(initial_monitoring.at("available") == true && initial_monitoring.at("cpu_window_ms") == "0" &&
            initial_monitoring.at("cpu_delta_ms") == "0", "Initial CPU sample should start an observation window");
    {
        auto peer = fx.peer();
        peer.send("HSUP ADBASE ADTIGR");
        require(::shutdown(peer.socket(), SHUT_WR) == 0);
        peer.drain_until_closed();
    }
    require(fx.get(users_route) == Json{{"schema", 1}, {"truncated", false}, {"users", Json::array()}});
    // The peer can observe EOF before the reactor publishes the completed turn.
    Json snapshot;
    process_test::wait_for([&] {
        snapshot = fx.status();
        return snapshot.at("network").at("closed_connections").get<std::uint64_t>() >= 1;
    }, 3s, "Status did not publish the closed ADC connection");
    require(snapshot.at("api_version") == "v1" && snapshot.at("observation").at("schema") == 1);
    const auto& observed = snapshot.at("observation").at("observed_unix_ms");
    const auto& age = snapshot.at("observation_age_ms");
    const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    require(observed.is_number_integer() && std::abs(observed.get<std::int64_t>() - now) < 10000);
    require(age.is_number_unsigned());
    const auto& server = snapshot.at("server");
    require(server.at("name") == "dc24h.eu" && server.at("product_id") == "dc24h" &&
            server.at("version") == dc24h::version && server.at("core_running") == true);
    const auto instance_id = server.at("instance_id").get<std::string>();
    require(std::regex_match(instance_id, std::regex("[0-9a-f]{32}")), "Invalid hub instance ID");
    const auto& board = snapshot.at("dashboard");
    require(board.at("schema") == 1 && board.at("core_running") == true &&
            board.at("database_enabled") == false && board.at("adc_frames") == "1");
    const auto& network = snapshot.at("network");
    const auto& search = snapshot.at("search").at("statistics");
    const auto& transfers = snapshot.at("transfers").at("statistics");
    const auto& kick = snapshot.at("kick");
    const auto& mute = snapshot.at("mute");
    const std::pair<const char*, const Json&> numeric[]{
        {"uptime_seconds", server.at("uptime_seconds")}, {"connections_accepted", network.at("accepted_connections")},
        {"connections_active", network.at("active_connections")}, {"bytes_received", network.at("received_bytes")},
        {"bytes_sent", network.at("sent_bytes")}, {"users_online", snapshot.at("users").at("online")},
        {"chat_received", snapshot.at("chat").at("received")}, {"search_queries", search.at("queries_received")},
        {"chat_errors", snapshot.at("chat").at("errors")}, {"chat_queued", snapshot.at("chat").at("queued")},
        {"chat_unavailable", snapshot.at("chat").at("unavailable")}, {"chat_refused", snapshot.at("chat").at("refused")},
        {"search_tracked", search.at("tracked_searches")}, {"transfers_ctm", transfers.at("ctm_received")},
        {"transfers_rcm", transfers.at("rcm_received")},
        {"transfers_peer_unsupported", transfers.at("peer_protocol_unsupported")},
        {"transfers_peer_failed", transfers.at("peer_connection_failed")},
    };
    for (const auto& [key, value] : numeric) {
        require(board.at(key) == value.dump(), "Incorrect dashboard counter " + std::string(key));
    }
    require(board.at("kicks_succeeded") == kick.at("succeeded") && board.at("kicks_refused") == kick.at("refused") &&
            board.at("mutes_applied") == mute.at("applied") && board.at("mutes_public_blocked") == mute.at("public_blocked") &&
            board.at("mutes_private_blocked") == mute.at("private_blocked"));
    expect_keys(board, {
        "schema", "core_running", "database_enabled", "uptime_seconds", "users_online", "users_peak",
        "users_logins", "connections_active", "connections_peak", "connections_accepted", "connections_rejected",
        "connections_closed", "security_rejected", "security_closed", "adc_frames", "adcs_handshakes",
        "bytes_received", "bytes_sent", "chat_received", "chat_public", "chat_private", "chat_rejected",
        "chat_flood_limited", "chat_errors", "chat_queued", "chat_unavailable", "chat_refused",
        "search_queries", "search_routed", "search_rejected", "search_results",
        "search_tracked", "transfers_ctm", "transfers_rcm", "transfers_peer_unsupported", "transfers_peer_failed",
        "kicks_succeeded", "kicks_refused", "mutes_applied", "mutes_public_blocked", "mutes_private_blocked",
    });
    require(network.at("accepted_connections") >= 1 && network.at("adc_frames") == 1);
    require(snapshot.at("database") == Json{{"enabled", false}});
    require(mute == Json{{"attempts", "0"}, {"applied", "0"}, {"cleared", "0"}, {"refused", "0"},
                         {"errors", "0"}, {"notice_failures", "0"}, {"public_blocked", "0"}, {"private_blocked", "0"}});
    const auto& config = snapshot.at("configuration");
    require(config.at("mode") == "hub" && config.at("restart_required") == true &&
            config.at("database").at("transport") == "unix" &&
            config.at("database").at("connect_timeout_seconds") == 5 &&
            config.at("authentication").at("login_timeout_seconds") == 30 &&
            config.at("authentication").at("enabled") == false);
    const auto text = snapshot.dump();
    excludes(text, fx.folder.string());
    excludes(text, "/proc");
    const auto& sample = snapshot.at("monitoring");
    expect_keys(sample, {
        "available", "cpu_user_ms", "cpu_system_ms", "cpu_window_ms", "cpu_delta_ms", "rss_bytes",
        "sessions_accepted", "sessions_negotiating", "sessions_identified", "sessions_ready", "sessions_closing",
        "sessions_closed", "sessions_created", "sessions_completed", "login_samples", "login_last_ms",
        "login_max_ms", "reactor_samples", "reactor_last_ms", "reactor_max_ms", "tracked_ips", "tracked_ipv6_64",
        "tracked_ipv6_48", "history_rejected", "accept_rate_pauses", "tls_rate_rejected", "input_rate_closed",
        "parser_work_closed",
    });
    const auto metric = [](const Json& monitor, const char* key) { return std::stoll(monitor.at(key).get<std::string>()); };
    require(sample.at("available") == true && metric(sample, "rss_bytes") > 0 &&
            sample.at("login_samples") == "0" && metric(sample, "reactor_samples") > 0 &&
            metric(sample, "reactor_max_ms") >= metric(sample, "reactor_last_ms") &&
            (sample.at("tracked_ips") == "0" || sample.at("tracked_ips") == "1"));
    for (const auto* key : {"tracked_ipv6_64", "tracked_ipv6_48", "history_rejected", "accept_rate_pauses",
                            "tls_rate_rejected", "input_rate_closed", "parser_work_closed"}) {
        require(sample.at(key) == "0", "Unexpected monitoring counter " + std::string(key));
    }
    constexpr auto window_minimum = 50ms;
    std::this_thread::sleep_for(window_minimum);
    require(fx.get(ready) == Json{{"status", "ready"}});
    const auto next = fx.get();
    require(next.at("server").at("instance_id") == instance_id, "Instance ID changed while the hub was running");
    const auto& again = next.at("monitoring");
    require(metric(again, "cpu_window_ms") >= window_minimum.count() &&
            metric(again, "cpu_user_ms") >= metric(sample, "cpu_user_ms") &&
            metric(again, "cpu_system_ms") >= metric(sample, "cpu_system_ms"));
    const auto log = fx.stop();
    require(!fs::exists(fx.api.endpoint));
    contains(log, "Local API listening");
    excludes(log, fx.api.token);
    excludes(log, private_route);
    excludes(log, fx.folder.string());
    fx.start();
    require(fx.get().at("server").at("instance_id") != instance_id, "Hub reused the instance ID after restart");
    fx.stop(SIGINT);
    require(!fs::exists(fx.api.endpoint));
}

void user_directory(const Programs& programs) {
    Fixture fx(programs);
    fx.start();
    expect_keys(fx.get(users_route, false, 401), {"error"});
    const auto pending = fx.peer();
    auto peer = fx.peer();
    peer.login("WebUser", 7);
    Json result;
    const auto deadline = std::chrono::steady_clock::now() + 2s;
    do {
        result = fx.get(users_route);
        if (!result.at("users").empty()) {
            break;
        }
        std::this_thread::sleep_for(50ms);
    } while (std::chrono::steady_clock::now() < deadline);
    require(result.at("schema") == 1 && result.at("truncated") == false && result.at("users").size() == 1);
    const auto& row = result.at("users").front();
    expect_keys(row, {"nickname", "sid", "transport", "role", "public_muted", "private_muted", "session"});
    require(row.at("nickname") == "WebUser" && row.at("sid") == peer.sid && row.at("transport") == "adc" &&
            row.at("role") == "guest" && row.at("public_muted") == false && row.at("private_muted") == false &&
            std::regex_match(row.at("session").get<std::string>(), std::regex("[1-9][0-9]{0,19}")));
    const auto encoded = result.dump();
    excludes(encoded, adc_identity(7).cid);
    excludes(encoded, "password");
    excludes(encoded, "email");
    excludes(fx.status().dump(), "WebUser");
    fx.decode(fx.request({.method = "POST", .target = users_route}), 405);
    fx.stop();
}

void framing(const Programs& programs) {
    Fixture fx(programs);
    fx.start();
    const std::pair<std::string, std::string> cases[] = {
        {"Content-Length: 1\r\n", "x"}, {"Content-Length: 0\r\n", "x"},
        {"Content-Length: 0\r\ncontent-length: 0\r\n", ""},
        {"Transfer-Encoding: chunked\r\nContent-Length: 0\r\n", ""},
        {"Authorization: Bearer " + fx.api.token + "\r\n", ""}, {"HOST: other\r\n", ""},
        {"Expect: 100-continue\r\n", ""}, {"Upgrade: websocket\r\n", ""},
        {" Folded: bad\r\n", ""}, {"Content-Length : 0\r\n", ""},
    };
    for (const auto& [headers, body] : cases) {
        fx.decode(fx.request({.headers = headers, .body = body}), 400);
    }
    const std::string malformed[] = {
        "GET / HTTP/1.1\nHost: local\n\n", "GET / HTTP/1.1\r\n\r\n",
        std::string("GET / HTTP/1.1\r\nHost: local\r\nX: ") + '\0' + "\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: local\r\nX: \xff\r\n\r\n",
    };
    for (const auto& request : malformed) {
        fx.decode(fx.raw(request), 400);
    }
    const auto head = api_request_head("GET", health_route, fx.api.token) + "X-Pad: ";
    fx.decode(fx.raw(head + std::string(8192 - head.size() - 4, 'a') + "\r\n\r\n"));
    fx.decode(fx.raw(head + std::string(8192, 'a')), 431);
    const auto valid = api_request_head("GET", health_route, fx.api.token) + "\r\n";
    fx.decode(fx.raw(valid + valid), 400);
    fx.decode(fx.request({.headers = "Content-Length: 0\r\n"}));
    require(fx.status().at("network").at("adc_frames") == 0);
}

void client_slots(const Programs& programs) {
    Fixture fx(programs, "max_connections=2\nrequest_timeout=1\n");
    fx.start();
    auto first = fx.connect();
    send_all(first.get(), "GET ");
    require(fx.status().at("api_security").at("pre_auth_evicted") == 1);
    require(read_api_reply(first).empty());
    auto idle = fx.connect();
    send_all(idle.get(), "GET ");
    std::this_thread::sleep_for(150ms);
    send_all(idle.get(), "/");
    require(read_api_reply(idle).empty());
    require(fx.status().at("api_security").at("pre_auth_timeouts") == 1);
    fx.stop();
    require(!fs::exists(fx.api.endpoint));

    Fixture parallel(programs);
    parallel.start();
    std::array<std::future<void>, 8> workers;
    for (auto& worker : workers) {
        worker = std::async(std::launch::async, [&] {
            for (int i = 0; i < 4; ++i) {
                parallel.decode(parallel.request());
            }
        });
    }
    for (auto& worker : workers) {
        worker.get();
    }
    auto held = parallel.connect();
    send_all(held.get(), "GET ");
    parallel.stop();
    require(read_api_reply(held).empty());
}

void rate_and_descriptors(const Programs& programs) {
    Fixture fx(programs);
    fx.start();
    const auto descriptors = fs::path("/proc") / std::to_string(fx.pid()) / "fd";
    const auto count = [&] { return std::distance(fs::directory_iterator(descriptors), fs::directory_iterator{}); };
    const auto baseline = count();
    const auto begin = std::chrono::steady_clock::now();
    for (int request = 0; request < 192; ++request) {
        fx.get(health_route);
    }
    require(std::chrono::steady_clock::now() - begin >= 900ms);
    require(fx.status().at("api_security").at("accept_rate_pauses") > 0);
    require(count() <= baseline + 1);
    fx.stop();
}

void token_rotation(const Programs& programs) {
    Fixture fx(programs, "request_timeout=5\n[hub]\nname_file=hub-name.txt\n");
    const auto name_file = fx.folder / "hub-name.txt";
    write_private_file(name_file, "Original\n");
    fx.start();
    const auto next = random_token();
    const auto publish = [&](fs::perms permissions = fs::perms::owner_read | fs::perms::owner_write) {
        const auto staged = fx.folder / "rotation.tmp";
        write_private_file(staged, next + '\n');
        fs::permissions(staged, permissions);
        fs::rename(staged, fx.token_file);
    };
    const auto request = [&](std::string_view token) {
        return fx.raw(api_request_head("GET", health_route, token) + "\r\n");
    };
    const auto wait_for = [&](unsigned expected) {
        const auto prefix = "HTTP/1.1 " + std::to_string(expected) + ' ';
        const auto deadline = std::chrono::steady_clock::now() + 3s;
        do {
            if (request(next).starts_with(prefix)) {
                return;
            }
            std::this_thread::sleep_for(50ms);
        } while (std::chrono::steady_clock::now() < deadline);
        throw std::runtime_error("Expected HTTP status did not follow token file replacement");
    };
    {
        const auto pending = fx.connect();
        constexpr std::string_view body = "name=Changed";
        const auto header = api_request_head("POST", name_route, fx.api.token) +
            "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: " +
            std::to_string(body.size()) + "\r\n\r\n";
        send_all(pending.get(), header);
        fx.decode(request(fx.api.token));
        publish();
        wait_for(200);
        send_all(pending.get(), body);
        fx.decode(read_api_reply(pending), 401);
    }
    require(read_file(name_file) == "Original\n");
    fx.decode(request(fx.api.token), 401);
    publish(fs::perms::owner_read | fs::perms::owner_write | fs::perms::group_read | fs::perms::others_read);
    wait_for(401);
    publish();
    wait_for(200);
    const auto metrics = fx.status(next).at("api_security");
    require(metrics.at("token_reloads") == 2 && metrics.at("token_reload_failures") >= 1);
    fx.stop();
}
