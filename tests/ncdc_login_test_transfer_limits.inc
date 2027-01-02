void LoginScenario::transfer_configuration() {
    const auto config = hub_.status()["transfers"]["configuration"];
    require(config["allowed_protocols"] == Json::array({protocol_}) && config["request_rate"] == 32,
            "Unexpected transfer configuration in hub status");
    for (const std::string denied : {"future/1.0", options_.peer_tls() ? "ADC/1.0" : "ADCS/1.0"}) {
        observer_->send(incoming("ECTM") + denied + " 1515 ConfigurationNcdcPrivate");
        expect(R"(ISTA 125 Connection\sprotocol\snot\spermitted FCECTM)");
    }
    const auto fence = presence("DEConfigurationNcdcFence");
    echo(fence);
    if (!options_.encrypted()) {
        capture_contains(false, fence + '\n');
        excludes(proxy_.captured(false), "ConfigurationNcdcPrivate");
    }
    excludes(hub_.log(), "ConfigurationNcdcPrivate");
}

void LoginScenario::transfer_errors() {
    const auto token = escape_adc(R"(ErrorNcdcPrivate Żółw \ token)");
    {
        const auto listener = listen_loopback();
        observer_->send(incoming("DCTM") + protocol_ + ' ' + std::to_string(ipv4_socket_port(listener)) + ' ' + token);
        const auto peer = accept_loopback(listener);
        const std::string_view expected = options_.peer_tls() ? "\x16\x03" : "CSUP ";
        std::string received;
        while (received.size() < expected.size()) {
            std::array<char, 4096> chunk{};
            const auto size = ::recv(peer.get(), chunk.data(), chunk.size(), 0);
            require(size > 0, "ncdc closed before starting the peer protocol");
            received.append(chunk.data(), static_cast<std::size_t>(size));
        }
        require(received.starts_with(expected), "Wrong ncdc peer protocol before socket reset");
        const linger reset{1, 0};
        require(::setsockopt(peer.get(), SOL_SOCKET, SO_LINGER, &reset, sizeof(reset)) == 0,
                "Cannot reset the peer connection");
    }

    observer_->send(incoming("DCTM") + "future/1.0 1515 " + token);
    bool unsupported = false;
    for (unsigned index = 0; index < 3; ++index) {
        const auto failure = read();
        if (failure.starts_with(outgoing("DSTA") + "141 ")) {
            contains(failure, " PRfuture/1.0");
            contains(failure, " TO" + token);
            unsupported = true;
            break;
        }
        require(failure.starts_with(outgoing("DSTA") + "142 "), "Unexpected ncdc peer failure status");
        contains(failure, " PR" + protocol_);
        contains(failure, " TO" + token);
    }
    require(unsupported, "ncdc did not report the unsupported peer protocol");
    observer_->send(incoming("DSTA") + "242 PeerFailure PR" + protocol_ + " TO" + token);
    echo("BMSG " + observer_->sid + " ErrorNcdcStillOnline");
    ncdc_.expect_text("ErrorNcdcStillOnline");
    ncdc_.input("/open dc24h_login\rErrorNcdcRecovery\r");
    expect("BMSG " + replacement_sid_ + " ErrorNcdcRecovery");
    ncdc_.expect_text("ErrorNcdcRecovery");
}

void LoginScenario::connection_security() {
    const bool active = options_.has("--connection-security-active");
    if (active) {
        activate();
    }
    ncdc_.clear();
    ncdc_.input("/open dc24h_login\r/browse ListObserver\r");
    ncdc_.expect_text("Connection operation not permitted");
    if (!options_.encrypted()) {
        const std::string command = active ? "DCTM" : "DRCM";
        capture_contains(true, outgoing(command));
        capture_contains(false, R"(ISTA 125 Connection\soperation\snot\spermitted FC)" + command + '\n');
    }
    ncdc_.input("/open dc24h_login\rSecurityNcdcRecovery\r");
    expect("BMSG " + replacement_sid_ + " SecurityNcdcRecovery");
    ncdc_.expect_text("SecurityNcdcRecovery");
}

void LoginScenario::transfer_limits() {
    const auto offer = incoming("DCTM") + "future/1.0 1515 LimitsNcdcPrivate";
    constexpr std::string_view limited = R"(ISTA 100 Connection\srequest\srate\slimit\sexceeded FCDCTM)";
    const auto unsupported = outgoing("DSTA") + "141 ";
    std::this_thread::sleep_for(1100ms);
    std::string burst;
    for (unsigned index = 0; index < 32; ++index) {
        burst += offer + '\n';
    }
    observer_->write(burst);
    const std::array received{read(), read()};
    require(std::ranges::count_if(received, [&](const auto& frame) { return frame.starts_with(limited); }) == 1 &&
            std::ranges::count_if(received, [&](const auto& frame) { return frame.starts_with(unsupported); }) == 1,
            "Transfer burst did not produce one rate notice and one routed rejection");
    std::this_thread::sleep_for(1100ms);
    observer_->send(offer);
    require(read().starts_with(unsupported), "Transfer rate budget did not recover");
    echo("BMSG " + observer_->sid + " LimitsNcdcRecovery");
    ncdc_.expect_text("LimitsNcdcRecovery");
    ncdc_.input("/open dc24h_login\rLimitsNcdcStillOnline\r");
    expect("BMSG " + replacement_sid_ + " LimitsNcdcStillOnline");
    excludes(hub_.log(), "LimitsNcdcPrivate");
}

void LoginScenario::check_transfer_statistics() {
    snapshot([&](const Json& status) {
        const auto& transfer = status["transfers"]["statistics"];
        if (transfer["ctm_received"].get<unsigned>() + transfer["rcm_received"].get<unsigned>() == 0) {
            return false;
        }
        for (const std::string kind : {"ctm_", "rcm_"}) {
            unsigned total = 0;
            for (const auto* outcome : {"routed", "rejected", "rate_limited", "recipient_limited", "errors"}) {
                total += transfer[kind + outcome].get<unsigned>();
            }
            if (transfer[kind + "received"] != total) {
                return false;
            }
        }
        if (options_.has("--transfer-limits") &&
            (transfer["ctm_rate_limited"] == 0 || transfer["peer_protocol_unsupported"] < 2)) {
            return false;
        }
        if (options_.has("--transfer-errors") &&
            (transfer["peer_protocol_unsupported"] < 1 || transfer["peer_connection_failed"] < 1)) {
            return false;
        }
        return true;
    });
}
