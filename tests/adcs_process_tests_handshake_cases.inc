    void reset_during_handshake() const {
        auto running = hub({.extra_sections = "[security]\nmax_tls_handshakes_per_ip=64\ntls_start_burst=64\n"});
        const auto context = trust_loopback_certificate(running.cert());
        const TlsSession hello(SSL_new(context.get()), SSL_free);
        require(hello != nullptr, "Cannot create ClientHello session");
        std::unique_ptr<BIO, decltype(&BIO_free)> input(BIO_new(BIO_s_mem()), BIO_free);
        std::unique_ptr<BIO, decltype(&BIO_free)> output(BIO_new(BIO_s_mem()), BIO_free);
        require(input && output, "Cannot create ClientHello memory streams");
        auto* wire = output.get();
        SSL_set_bio(hello.get(), input.release(), output.release());
        SSL_set_connect_state(hello.get());
        const int handshake = SSL_do_handshake(hello.get());
        require(SSL_get_error(hello.get(), handshake) == SSL_ERROR_WANT_READ, "Expected ClientHello bytes");
        std::array<char, 4096> bytes{};
        const int size = BIO_read(wire, bytes.data(), static_cast<int>(bytes.size()));
        require(size > 0 && BIO_ctrl_pending(wire) == 0, "Cannot capture full ClientHello");

        for (int count = 0; count < 32; ++count) {
            const auto socket = running.connect_socket(true);
            send_all(socket.get(), std::string_view(bytes.data(), static_cast<std::size_t>(size)));
            const linger reset{1, 0};
            require(::setsockopt(socket.get(), SOL_SOCKET, SO_LINGER, &reset, sizeof(reset)) == 0,
                    "Cannot configure test connection reset");
        }
        auto recovered = running.connect(true);
        recovered->send("HSUP ADBASE");
        recovered->finish_tls();
        expect_counters(running.stop(), {1, 0, 0, 0});
    }

    void concurrent_bad_handshakes_after_restart() const {
        for (int generation = 0; generation < 2; ++generation) {
            auto running = hub();
            std::vector<std::future<void>> workers;
            for (int worker = 0; worker < 8; ++worker) {
                workers.push_back(std::async(std::launch::async, [&running, worker] {
                    for (int index = worker; index < 12; index += 8) {
                        const auto socket = running.connect_socket(true);
                        send_all(socket.get(), "NOT TLS\n");
                    }
                }));
            }
            for (auto& worker : workers) {
                worker.get();
            }
            auto recovered = running.connect(true);
            recovered->send("HSUP ADBASE");
            recovered->finish_tls();
            const auto log = running.stop();
            expect_counters(log, {1, 0, 0, 0});
            expect_private_values_absent(log, {"event=output_limit"});
        }
    }

    void start_budget() const {
        auto running = hub({.extra_sections = "[security]\ntls_starts_per_second=1\ntls_start_burst=1\n"});
        auto first = running.connect(true);
        first->handshake();
        {
            AdcPeer denied(running.connect_socket(true));
            denied.expect_eof();
        }
        auto plain = running.connect();
        plain->handshake();
        first->finish_tls();
        std::this_thread::sleep_for(1050ms);
        auto recovered = running.connect(true);
        recovered->handshake();
        recovered->finish_tls();
        expect_log(running.stop(), "ADCS handshake start rate reached");
    }

    void simultaneous_streams_and_shutdown() const {
        // Give instrumented builds the same stream deadline at both ends.
        constexpr auto stream_io_timeout = 20s;
        auto running = hub({.extra_sections = "[security]\nmax_frames_per_second=100000\nframe_burst=100000\n"
                                               "parser_work_burst=67108864\noutput_timeout=" +
                                               std::to_string(stream_io_timeout.count()) + '\n'});
        const auto context = trust_loopback_certificate(running.cert());
        std::vector<std::unique_ptr<AdcPeer>> clients;
        for (unsigned index = 0; index < 12; ++index) {
            auto client = std::make_unique<AdcPeer>(running.connect_socket(true, stream_io_timeout), &context);
            client->login("Throughput" + std::to_string(index), index + 1);
            clients.push_back(std::move(client));
        }

        const std::string payload(60000, '\n');
        std::promise<void> start;
        const auto ready = start.get_future().share();
        std::vector<std::future<void>> exchanges;
        for (const auto& client : clients) {
            exchanges.push_back(std::async(std::launch::async, [peer = client.get(), ready, &payload] {
                require(ready.wait_for(5s) == std::future_status::ready, "TLS stream start timed out");
                peer->write(payload);
                const auto own = "BINF " + peer->sid + " DEStreamComplete";
                peer->send(own);
                while (peer->line() != own) {
                    // Earlier joins and other clients' updates can precede this acknowledgement.
                }
            }));
        }
        start.set_value();
        for (auto& exchange : exchanges) {
            exchange.get();
        }

        AdcPeer stalled(running.connect_socket(true));
        auto active = running.connect(true);
        active->handshake();
        expect_counters(running.stop(), {37, 0, 0, 720000});
        for (const auto& client : clients) {
            client->drain_until_closed(false);
        }
        active->expect_eof();
        require(stalled.drain_until_closed().empty(), "Incomplete handshake received application data");
    }

private:
    AdcHub hub(AdcHubOptions options = {}) const {
        options.strict_tls_eof = true;
        return AdcHub(binary_, openssl_, "dc24h-adcs", std::move(options));
    }
