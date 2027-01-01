void serve(std::stop_token stop, void (*ready)()) {
    if (current_sid() != L"S-1-5-18") { throw std::runtime_error("Run maintenance through its system service"); }
    const auto gateway = private_pipe::lookup_service_sid(L"NT SERVICE\\dc24h-webadmin");
    const PipeTokenPrincipals principals{L"S-1-5-18", gateway};
    const PipeTokenPrincipals account{private_pipe::lookup_service_sid(L"NT SERVICE\\dc24h-stage4"), gateway};
    const auto shared = program_data() / "dc24h-stage4-shared";
    const auto account_token = shared / "account.token";
    const auto credential = utf8((shared / "maintenance.token").native());
    const auto pipe = private_pipe::create(endpoint, maximum, principals);
    maxmind::Databases databases(program_data() / "dc24h" / "maxminddb");
    const Token startup(credential, &principals);
    auto adc = start_stage4_adc_maintenance_api([stop](const api::Request& request) {
        return handle_adc_owner(request.body, stop);
    });
    std::jthread scheduled([&](std::stop_token canceled) {
        while (!canceled.stop_requested()) {
            try {
                const MaintenanceLock lock;
                databases.check_updates(canceled);
            } catch (const std::exception&) {}
            std::condition_variable_any wake;
            std::mutex mutex;
            std::unique_lock lock(mutex);
            wake.wait_for(lock, canceled, std::chrono::seconds(30), [] { return false; });
        }
    });
    ready();
    while (!stop.stop_requested()) {
        try {
            Channel channel(pipe.get(), maximum, stop);
            channel.connect();
            const Token token(credential, &principals);
            serve_request(pipe.get(), channel, principals, token, account, account_token, databases, stop);
        } catch (const std::exception&) {}
        DisconnectNamedPipe(pipe.get());
    }
}

std::string request(const std::string& token_path, std::string_view wire) {
    const auto header = parse(wire);
    const PipeTokenPrincipals principals{L"S-1-5-18", private_pipe::lookup_service_sid(L"NT SERVICE\\dc24h-webadmin")};
    const Token token(token_path, &principals);
    const auto pipe = private_pipe::open(endpoint);
    Channel channel(pipe.get(), maximum);
    const auto challenge = channel.read(digest_size);
    if (challenge.size() != digest_size) { private_pipe::fail(); }
    const auto client = private_pipe::nonce();
    const auto session = challenge + client;
    channel.write(client + token.mac("maint-client-v1", session));
    if (!matches(token.mac("maint-server-v1", session), channel.read(digest_size))) { private_pipe::fail(); }
    send(channel, token, "maint-request-v1", session, wire);
    if (header.upload) {
        auto message = channel.read(maximum, response_timeout);
        private_pipe::Erase erase{message};
        if (message.size() == digest_size && matches(token.mac("maint-continue-v1", session), message)) {
            std::array<char, chunk_size> bytes{};
            std::size_t sequence{};
            const auto deadline = GetTickCount64() + upload_timeout;
            for (auto remaining = header.upload; remaining;) {
                const auto received = std::fread(bytes.data(), 1, std::min(bytes.size(), remaining), stdin);
                if (!received) { private_pipe::fail(); }
                // Archive validation can pause reads while the installer finishes a frame.
                send(channel, token, "maint-chunk-v1-" + std::to_string(sequence++), session, {bytes.data(), received},
                     upload_time_left(deadline));
                remaining -= received;
            }
            if (std::fgetc(stdin) != EOF || std::ferror(stdin)) { private_pipe::fail(); }
            send(channel, token, "maint-upload-end-v1", session, "", upload_time_left(deadline));
        } else {
            if (message.size() < digest_size) { private_pipe::fail(); }
            const auto body = std::string_view(message).substr(digest_size);
            if (!matches(token.mac("maint-response-v1", session, body), std::string_view(message).substr(0, digest_size))) {
                private_pipe::fail();
            }
            channel.write("ok");
            return std::string(body);
        }
    }
    auto body = receive(channel, token, "maint-response-v1", session, chunk_size, response_timeout);
    channel.write("ok");
    return body;
}
