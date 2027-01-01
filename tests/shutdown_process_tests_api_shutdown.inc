ApiResponse set_hub_name(const fs::path& endpoint, std::string_view token) {
    constexpr std::string_view body = "name=Changed";
    const auto request = api_request_head("POST", "/api/v1/hub/name", token) +
                         "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: " +
                         std::to_string(body.size()) + "\r\n\r\n" + std::string(body);
    const auto socket = connect_api(endpoint);
    send_all(socket.get(), request);
    return parse_api_reply(read_api_reply(socket));
}

void expect_write_gate(const ApiCredentials& api) {
    require(request_api(api.endpoint, "GET", "/api/v1/ready", api.token).status == 503,
            "API still reported readiness during shutdown");
    const auto response = set_hub_name(api.endpoint, api.token);
    require(response.status == 503 && Json::parse(response.body) == Json{{"error", "shutting_down"}},
            "API failed to report the shutdown write gate");
}

void ini_directory_replacement(const Executables& binaries) {
    Fixture fixture(binaries);
    const auto original = fixture.directory.path / "source";
    fs::create_directory(original);
    const auto relocated = original / fixture.ini.filename();
    fs::rename(fixture.ini, relocated);
    fixture.ini = relocated;
    auto child = fixture.start("ini_directory");
    child.out.marker("ini_directory\n");
    fs::rename(original, fixture.directory.path / "moved");
    fs::create_directory(original);
    write_private_file(fixture.ini, "[logging]\nfile=unexpected.log\n");
    child.release();
    child.wait(2);
    contains(child.err.finish(), "Configuration path changed while reading");
    require(!fs::exists(original / "unexpected.log"), "Hub used the replacement configuration directory");
}

void fatal_diagnostics(const Executables& binaries) {
    Fixture fixture(binaries);
    fixture.tls();
    fixture.config("[logging]\nlevel=off\n[general]\nlanguage=pl\n");
    const auto diagnostics = fixture.directory.path / "fatal.jsonl";
    auto child = fixture.start("fatal", -1, {"DC24H_CONNECTION_LOG=" + diagnostics.string()});
    child.wait(1);
    const auto log = child.err.finish();
    std::istringstream lines(log);
    std::string first, extra;
    require(static_cast<bool>(std::getline(lines, first)) && !std::getline(lines, extra),
            "Expected one fatal diagnostic");
    contains(first, "Błąd huba: Nieoczekiwany błąd procesu");
    const auto records = read_file(diagnostics);
    std::istringstream json_lines(records);
    unsigned failed = 0;
    for (std::string line; std::getline(json_lines, line);) {
        if (Json::parse(line).at("event") == "hub_failed") {
            ++failed;
        }
    }
    require(failed == 1, "Expected one hub_failed event");
    for (const auto* output : {&log, &records}) {
        for (const auto* private_text : {"TEST_PRIVATE_FATAL", "UNTRUSTED_LINE", "\x1b"}) {
            excludes(*output, private_text);
        }
    }
}

void fatal_stderr(const Executables& binaries) {
    Fixture fixture(binaries);
    fixture.tls();
    fixture.config("[logging]\nlevel=off\n");
    for (const bool keep_reader : {true, false}) {
        Channel channel;
        if (keep_reader) {
            channel.fill();
        } else {
            channel.read = Fd{};
        }
        auto child = fixture.start("fatal", channel.write.get());
        child.wait(1);
        require(channel.blocking(), "Fatal handler changed stderr flags");
    }
    for (const std::string_view phase : {"fatal", "fatal_blocked_stderr"}) {
        const auto log = fixture.directory.path / "fatal.log";
        const Fd file(::open(log.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600));
        require(file.get() >= 0, "Cannot open fatal diagnostic file");
        auto child = fixture.start(phase, file.get());
        child.wait(1);
        if (phase == "fatal") {
            contains(read_file(log), "Hub failure: Unexpected process error");
        }
    }
}

void database_handshake(const Executables& binaries) {
    Fixture fixture(binaries);
    const auto endpoint = fixture.directory.path / "db.sock";
    const auto password = fixture.directory.path / "db.password";
    write_private_file(password, "fixture-only-password\n");
    fixture.config("[database]\nenabled=on\nsocket=" + endpoint.string() + "\npassword_file=" +
                   password.string() + "\ntimeout=60\n");
    const auto listener = listen_unix(endpoint);
    auto child = fixture.start();
    pollfd input{listener.get(), POLLIN, 0};
    require(::poll(&input, 1, 5000) > 0, "Hub did not reach the database greeting");
    const Fd peer(::accept4(listener.get(), nullptr, nullptr, SOCK_CLOEXEC));
    const timeval timeout{1, 0};
    require(peer.get() >= 0 && ::setsockopt(peer.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0,
            "Cannot accept the database fixture connection");
    child.signal();
    child.wait(0);
    char byte{};
    require(::recv(peer.get(), &byte, 1, 0) == 0, "Hub did not close the database connection");
    const auto log = child.err.finish();
    contains(log, "Received SIGTERM");
    excludes(log, "Core running");
}

void api_bind(const Executables& binaries) {
    Fixture fixture(binaries);
    const auto api = fixture.api();
    auto child = fixture.start("api");
    child.out.marker("api\n");
    require(fs::is_socket(api.endpoint), "API did not create its socket");
    child.signal();
    child.err.marker("Received SIGTERM");
    child.release();
    child.wait(0);
    require(!fs::exists(api.endpoint), "API left a socket after an interrupted bind");
    excludes(child.err.finish(), "Core running");
}

void api_resource_errors(const Executables& binaries) {
    Fixture fixture(binaries);
    const auto api = fixture.api();
    auto child = fixture.start("api_resources");
    child.err.listener("Network");
    const auto start = std::chrono::steady_clock::now();
    const auto counters = fetch_status(api.endpoint, api.token).at("api_security");
    require(std::chrono::steady_clock::now() - start >= 1400ms, "API resource retry did not back off");
    require(counters.at("accept_resource_pauses") == 4 && counters.at("worker_failures") == 0,
            "API did not recover from all four accept errors");
    child.signal();
    child.wait(0);
}

void api_worker_recovery(const Executables& binaries) {
    Fixture fixture(binaries);
    const auto cert = fixture.tls();
    const auto tls = trust_loopback_certificate(cert);
    const auto api = fixture.api();
    auto child = fixture.start("api_worker");
    const auto plain_port = child.err.listener("Network");
    const auto tls_port = child.err.listener("ADCS");
    for (const bool encrypted : {false, true}) {
        const auto failed = connect_api(api.endpoint);
        require(read_api_reply(failed).empty(), "Failed API worker sent a response");
        AdcPeer peer(connect_ipv4_loopback(encrypted ? tls_port : plain_port), encrypted ? &tls : nullptr);
        peer.handshake();
        child.err.marker("Local API worker recovered", encrypted ? 2 : 1);
    }
    const auto status = fetch_status(api.endpoint, api.token);
    require(status.at("server").at("core_running") == true, "Core stopped after API worker failures");
    const auto& counters = status.at("api_security");
    require(counters.at("worker_failures") == 2 && counters.at("worker_restarts") == 2,
            "API worker recovery counters were incorrect");
    child.signal();
    child.wait(0);
}

void replacement_socket(const Executables& binaries) {
    Fixture fixture(binaries);
    const auto api = fixture.api();
    auto child = fixture.start("api_replacement");
    child.err.listener("Network");
    child.signal();
    child.out.marker("api_replacement\n");
    fs::rename(api.endpoint, fixture.directory.path / "original.sock");
    write_private_file(api.endpoint, "replacement");
    child.release();
    child.wait(0);
    require(read_file(api.endpoint) == "replacement", "API cleanup changed the replacement file");
}
