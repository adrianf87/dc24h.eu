template<class Action> void invalid(Action action) {
    bool rejected = false;
    try { action(); } catch (const std::invalid_argument&) { rejected = true; }
    require(rejected, "Invalid configuration was accepted");
}

std::size_t fd_count() {
    std::size_t count = 0;
    for ([[maybe_unused]] const auto& entry : std::filesystem::directory_iterator("/proc/self/fd")) { ++count; }
    return count;
}

template<class Condition> void wait_for(Condition condition, const char* message) {
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    while (!condition()) {
        require(std::chrono::steady_clock::now() < deadline, message);
        std::this_thread::sleep_for(2ms);
    }
}

std::jthread run_with_faults(dc24h::network::TcpServer& server, FaultFixture& fixture, std::exception_ptr& error,
                            std::function<void()> draining = {}) {
    return std::jthread([&, draining = std::move(draining)](std::stop_token token) {
        const std::stop_callback stop(token, [&] { server.request_stop(); });
        faults = &fixture;
        try { server.run({}, draining); }
        catch (...) { error = std::current_exception(); }
        faults = nullptr;
    });
}

class LoopbackClient final {
public:
    explicit LoopbackClient(const sockaddr_storage& address)
        : fd_(::socket(address.ss_family, SOCK_STREAM | SOCK_CLOEXEC, 0)) {
        require(fd_ >= 0, "Cannot create client fixture");
        const timeval timeout{4, 0};
        const auto size = address.ss_family == AF_INET6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in);
        if (::setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0 ||
            ::connect(fd_, reinterpret_cast<const sockaddr*>(&address), static_cast<socklen_t>(size)) != 0) {
            ::close(fd_);
            throw std::runtime_error("Cannot connect client fixture");
        }
    }
    ~LoopbackClient() { ::close(fd_); }
    LoopbackClient(const LoopbackClient&) = delete;
    LoopbackClient& operator=(const LoopbackClient&) = delete;

    void write(std::string_view bytes) const {
        require(::send(fd_, bytes.data(), bytes.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(bytes.size()), "Cannot send fixture input");
    }
    void finish_writing() const {
        require(::shutdown(fd_, SHUT_WR) == 0, "Cannot half-close fixture input");
    }
    std::string negotiate() const {
        constexpr std::string_view prefix = "ISUP ADBASE ADTIGR\nISID ";
        write("HSUP ADBASE ADTIGR\n");
        std::string reply;
        while (reply.size() < prefix.size() + 5) {
            std::array<char, 128> bytes{};
            const auto used = ::recv(fd_, bytes.data(), bytes.size(), 0);
            require(used > 0, "Hub did not accept and negotiate the client");
            reply.append(bytes.data(), static_cast<std::size_t>(used));
        }
        require(reply.starts_with(prefix) && reply.ends_with('\n'), "Incomplete SUP/SID reply");
        return reply.substr(prefix.size(), 4);
    }
    void expect_closed() const {
        char byte{};
        const auto received = ::recv(fd_, &byte, sizeof(byte), 0);
        require(received == 0 || (received == -1 && errno == ECONNRESET), "Rejected client socket retained");
    }
    std::string drain() const {
        std::string reply;
        std::array<char, 128> buffer{};
        for (auto count = ::recv(fd_, buffer.data(), buffer.size(), 0); count != 0;
             count = ::recv(fd_, buffer.data(), buffer.size(), 0)) {
            require(count > 0 && reply.size() < 1024, "Missing or unbounded terminal reply");
            reply.append(buffer.data(), static_cast<std::size_t>(count));
        }
        return reply;
    }

private:
    int fd_;
};

bool ipv6_available() {
    const int fd = ::socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0 && (errno == EAFNOSUPPORT || errno == EPROTONOSUPPORT)) { return false; }
    require(fd >= 0, "Cannot create IPv6 test probe");
    sockaddr_in6 address{};
    address.sin6_family = AF_INET6;
    address.sin6_addr = in6addr_loopback;
    const int result = ::bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address));
    const int error = errno;
    ::close(fd);
    if (result != 0 && error == EADDRNOTAVAIL) { return false; }
    require(result == 0, "Cannot bind IPv6 test probe");
    return true;
}

void admission_recovery(dc24h::logging::Logger& logger, Fault fault, bool stop_during_retry = false) {
    const auto baseline = fd_count();
    {
        FaultFixture fixture{.fault = fault};
        dc24h::network::Options options;
        const bool dual_stack = fault == Fault::watch && ipv6_available();
        options.listeners = {{"127.0.0.1", 0}, {dual_stack ? "::1" : "127.0.0.1", 0}};
        options.security.max_pending_logins = 2;
        options.security.max_pending_per_ip = 2;
        options.security.max_accepts_per_minute = 3;
        dc24h::network::TcpServer server(logger, options);
        std::exception_ptr error;
        auto worker = run_with_faults(server, fixture, error);
        wait_for([&] { return server.listeners_ready(); }, "Listeners never became ready");
        require(fixture.listener_mask == 3 && server.listeners_started(), "Missing startup listeners");
        if (dual_stack) { require(fixture.ipv6_only == 1, "IPv6 socket must have IPV6_V6ONLY"); }
        // The reactor publishes the initial bound addresses before readiness.
        const auto addresses = fixture.addresses;
        const LoopbackClient existing(addresses[0]);
        wait_for([&] { return server.statistics().sessions_created == 1; }, "Initial connection never committed");
        fixture.armed = true;
        const LoopbackClient rejected(addresses[0]);
        rejected.expect_closed();
        wait_for([&] { return server.statistics().accept_pauses == 1; }, "Accept cooldown not observed");
        const auto paused = server.statistics();
        require(server.listeners_started() && !server.listeners_ready() && fixture.listener_mask == 0 &&
                paused.accept_cooldown && !paused.accepting && paused.connection_capacity_available,
                "Cooldown reported as ready or changed bound/capacity state");
        require(paused.active == 1 && paused.accepted == 1 && paused.rejected == 1 &&
                paused.sessions_created == 1 && paused.sessions_completed == 0, "Failed admission changed committed counters");
        wait_for([&] {
            const auto capacity = server.statistics().user_capacity_status;
            return capacity && capacity->admission.paused == dc24h::users::AdmissionPause::resources &&
                capacity->admission.resource_pauses == 1 && capacity->admission.descriptor_pauses == 0;
        }, "Resource pause was not visible in session capacity");
        if (fault == Fault::watch) {
            wait_for([&] { return fixture.rollback_count >= 1; }, "Missing partial listener rollback");
            require(!server.listeners_ready() && fixture.listener_mask == 0, "Partial listener set published readiness");
            if (!stop_during_retry) {
                wait_for([&] { return fixture.rollback_count == 2; }, "Second listener rearm failure was not retried");
                require(!server.listeners_ready() && fixture.listener_mask == 0, "Repeated rearm failure left a listener watched");
            }
        } else {
            require(fixture.allocation_errors == 1 && fixture.client_unwatched == 1, "Missing allocation rollback or client unwatch");
        }
        existing.negotiate();
        if (!stop_during_retry) {
            wait_for([&] { return server.listeners_ready(); }, "Listener set did not recover");
            require(fixture.listener_mask == 3 && server.statistics().accept_pauses == 1, "Invalid recovery state");
            wait_for([&] {
                const auto capacity = server.statistics().user_capacity_status;
                return capacity && !capacity->admission.paused && capacity->admission.resource_pauses == 1;
            }, "Accept recovery did not clear the cause or retained repeated retries");
            for (std::size_t i = 0; i < addresses.size(); ++i) {
                {
                    const LoopbackClient recovered(addresses[i]);
                    recovered.negotiate();
                }
                wait_for([&] { return server.statistics().active == 1; }, "Recovered client did not release its slot");
            }
        }
        server.request_stop();
        worker.join();
        if (error) { std::rethrow_exception(error); }
        const auto stopped = server.statistics();
        require(!server.listeners_started() && !server.listeners_ready() && stopped.active == 0 &&
                stopped.closed == stopped.accepted && stopped.sessions_completed == stopped.sessions_created,
                "Stop left a listener or session active");
    }
    require(fd_count() == baseline, "Admission or rearm leaked descriptors");
}

void parser_and_hangup_recovery(dc24h::logging::Logger& logger, Fault fault) {
    const auto baseline = fd_count();
    {
        FaultFixture fixture{.fault = fault};
        dc24h::network::Options options;
        options.listeners = {{"127.0.0.1", 0}, {"127.0.0.1", 0}};
        constexpr std::string_view header = "HMSG ";
        std::string body = std::string(header) + "Café";
        const bool full_frame = fault == Fault::parser_work || fault == Fault::byte_rate;
        const bool quota = full_frame || fault == Fault::frame_quota;
        body.resize(full_frame ? 16384 : body.size() + 164, 'a');
        const auto input = fault == Fault::hangup ? std::string(24, '\n') + "HSUP ADBASE ADTIGR\n" :
            (quota ? "\n" : "") + body + '\n';
        if (fault != Fault::hangup) {
            // NFC reserves one UTF-32 slot per byte of the decoded parameter.
            fixture.parser_allocation_size = (body.size() - header.size()) * sizeof(std::int32_t);
        }
        if (fault == Fault::frame_quota) { options.security.max_frames_per_second = 1; }
        if (fault == Fault::parser_work) { options.security.parser_work = {1, dc24h::security::parser_work_units(16384)}; }
        if (fault == Fault::byte_rate) { options.security.input_per_connection = {1, 16385}; }
        if (fault == Fault::decode_deadline) { options.security.partial_frame_timeout = 1s; }
        dc24h::network::TcpServer server(logger, options);
        std::exception_ptr error;
        auto worker = run_with_faults(server, fixture, error);
        wait_for([&] { return server.listeners_ready(); }, "Fixture listeners never became ready");
        const LoopbackClient existing(fixture.addresses[0]);
        wait_for([&] { return server.statistics().sessions_created == 1; }, "Healthy fixture was not accepted");
        fixture.armed = true;
        const LoopbackClient peer(fixture.addresses[0]);
        peer.write(input);
        if (quota || fault == Fault::decode_deadline) {
            require(peer.drain().starts_with("ISTA 240 "), "Missing terminal security status");
        }
        else { peer.expect_closed(); }
        wait_for([&] { return server.statistics().closed == 1; }, "Input fixture did not release its session");
        const auto measured = server.statistics();
        require(measured.active == 1 && measured.accepted == 2 && measured.rejected == 0 && fixture.client_unwatched == 1 &&
                measured.accept_pauses == 0 && server.listeners_ready(), "Input fault disturbed healthy client or listeners");
        if (fault == Fault::hangup) {
            require(measured.adc_keepalives == 24 && measured.adc_frames == 1 && measured.received_bytes == input.size(),
                    "HUP lost input across read turns");
        } else if (quota) {
            require(fixture.allocation_errors == 0 && measured.security_closed == 1 && measured.adc_keepalives == 1 &&
                    measured.adc_frames == 0 && measured.adc_invalid == 0, "Over-quota frame reached the parser");
            require(measured.transport_security.parser_work_closed == (fault == Fault::parser_work ? 1U : 0U) &&
                    measured.transport_security.input_rate_closed == (fault == Fault::byte_rate ? 1U : 0U),
                    "Wrong input quota recorded");
        } else if (fault == Fault::decode_deadline) {
            require(fixture.decode_pauses == 1 && measured.security_closed == 1 &&
                    measured.adc_frames == 0 && measured.adc_invalid == 0, "Expired decoding result dispatched");
        } else {
            require(fixture.allocation_errors == 1 && measured.adc_frames == 0 && measured.adc_invalid == 0,
                    "Parser allocation failure committed a frame or was counted as invalid input");
        }
        existing.negotiate();
        const LoopbackClient next(fixture.addresses[1]);
        next.negotiate();
        server.request_stop();
        worker.join();
        if (error) { std::rethrow_exception(error); }
        require(server.statistics().sessions_completed == 3, "Input fixture leaked a session");
    }
    require(fd_count() == baseline, "Input fault leaked descriptors");
}

void global_admission_budget(dc24h::logging::Logger& logger) {
    FaultFixture fixture{.fault = Fault::none};
    dc24h::network::Options options;
    options.listeners = {{"127.0.0.1", 0}, {"127.0.0.1", 0}};
    options.security.accept_attempts = {1, 1};
    dc24h::network::TcpServer server(logger, options);
    std::exception_ptr error;
    auto worker = run_with_faults(server, fixture, error);
    wait_for([&] { return server.listeners_ready(); }, "Rate fixture listeners never became ready");
    const auto initial_observation = server.statistics().observed_unix_ms;
    require(initial_observation.has_value(), "Ready reactor must publish an observation timestamp");
    const LoopbackClient existing(fixture.addresses[0]);
    wait_for([&] { return server.statistics().transport_security.accept_rate_pauses == 1; }, "Rate pause was not observed");
    require(server.statistics().accept_cooldown && fixture.listener_mask == 0, "Rate pause left a listener watched");
    const LoopbackClient queued(fixture.addresses[1]);
    existing.negotiate();
    require(server.statistics().accepted == 1, "Second listener bypassed the global attempt budget");
    queued.negotiate();
    require(server.statistics().accepted == 2 && server.statistics().rejected == 0, "Queued client did not recover");
    wait_for([&] { return server.statistics().observed_unix_ms > initial_observation; },
             "Reactor observation timestamp never advanced");
    server.request_stop();
    worker.join();
    if (error) { std::rethrow_exception(error); }
}

void consistent_statistics_during_admission(dc24h::logging::Logger& logger) {
    using dc24h::network::Statistics;
    using dc24h::network::TcpServer;
    const auto consistent = [](const Statistics& sample) {
        const auto managed = sample.sessions_accepted + sample.sessions_negotiating +
            sample.sessions_identified + sample.sessions_ready + sample.sessions_closing + sample.sessions_closed;
        return sample.active == managed && sample.accepted == sample.active + sample.closed &&
            sample.sessions_created == sample.accepted && sample.sessions_completed == sample.closed &&
            sample.sessions_ready == sample.online_users &&
            (!sample.user_capacity_status || sample.user_capacity_status->usage.sessions.reserved == managed);
    };
    FaultFixture fixture{.fault = Fault::none};
    dc24h::network::Options options;
    options.listeners = {{"127.0.0.1", 0}};
    const TcpServer* source{};
    bool mixed_sample = false;
    // This callback runs after processing socket activity and before the next
    // publication. A statistics reader can observe precisely this point.
    options.current_hub_profile = [&]() -> std::shared_ptr<const dc24h::hub::Profile> {
        mixed_sample |= !consistent(source->statistics());
        return {};
    };
    TcpServer server(logger, options);
    source = &server;
    std::exception_ptr error;
    auto worker = run_with_faults(server, fixture, error);
    wait_for([&] { return server.listeners_ready(); }, "Statistics fixture listener never became ready");
    {
        const LoopbackClient client(fixture.addresses[0]);
        client.negotiate();
        wait_for([&] {
            const auto sample = server.statistics();
            return sample.sessions_created == 1 && sample.sent_bytes > 0;
        }, "Statistics fixture did not publish the negotiated connection");
    }
    wait_for([&] { return server.statistics().sessions_completed == 1; },
             "Statistics fixture did not publish the closed connection");
    server.request_stop();
    worker.join();
    if (error) { std::rethrow_exception(error); }
    require(!mixed_sample && consistent(server.statistics()),
            "Statistics combined transport and session counters from different reactor turns");
}

void consistent_statistics_during_ban_refresh(dc24h::logging::Logger& logger) {
    dc24h::network::Options options;
    options.bans = std::make_shared<const dc24h::bans::Directory>(std::vector<dc24h::bans::Rule>{});
    dc24h::network::TcpServer server(logger, options);
    constexpr std::uint64_t refresh_count = 10000;
    std::atomic<bool> finished{};
    std::jthread worker([&] {
        for (std::uint64_t refresh = 0; refresh < refresh_count; ++refresh) {
            server.note_ban_refresh(false);
            server.note_ban_refresh(true);
        }
        finished = true;
    });

    do {
        const auto sample = server.statistics().ban_refresh;
        require(sample.enabled && sample.failures == sample.reads + (sample.degraded ? 1U : 0U) &&
                ((sample.last_success_at != 0) == (sample.reads != 0)),
                "Ban refresh statistics combined different refresh results");
    } while (!finished);
    worker.join();

    const auto sample = server.statistics().ban_refresh;
    require(sample.reads == refresh_count && sample.failures == refresh_count && !sample.degraded,
            "Ban refresh statistics lost a completed refresh");
}
