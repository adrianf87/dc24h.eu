struct ClearInput {
    char* data;
    std::size_t size;
    ~ClearInput() { OPENSSL_cleanse(data, size); }
};

struct Socket {
    SOCKET value{INVALID_SOCKET};
    explicit Socket(SOCKET s) : value(s) {}
    Socket(Socket&& other) noexcept : value(std::exchange(other.value, INVALID_SOCKET)) {}
    ~Socket() { close(); }
    void close() noexcept {
        if (value != INVALID_SOCKET) { closesocket(std::exchange(value, INVALID_SOCKET)); }
    }
};

Socket listen_on(const network::Endpoint& endpoint, bool secure, logging::Logger& logger) {
    network::tcp_detail::SocketLength length{};
    const auto address = network::tcp_detail::socket_address(endpoint, length);
    const auto fail = [&](std::string_view operation) {
        const auto error = WSAGetLastError();
        const auto text = network::tcp_detail::format_endpoint(endpoint.address, endpoint.port);
        network::log_listener_failure(logger, text, secure, operation, error);
        throw std::runtime_error(std::string(operation) + (secure ? " ADCS " : " ADC ") + text +
                                 " (Winsock " + std::to_string(error) + ')');
    };
    const auto family = address.ss_family;
    Socket socket(WSASocketW(family, SOCK_STREAM, IPPROTO_TCP, nullptr, 0,
                            WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT));
    if (socket.value == INVALID_SOCKET) { fail("create TCP listener"); }
    const BOOL enabled = TRUE;
    if (family == AF_INET6 && setsockopt(socket.value, IPPROTO_IPV6, IPV6_V6ONLY,
                                        reinterpret_cast<const char*>(&enabled), sizeof enabled)) {
        fail("set IPV6_V6ONLY on TCP listener");
    }
    if (setsockopt(socket.value, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                   reinterpret_cast<const char*>(&enabled), sizeof enabled)) {
        fail("set SO_EXCLUSIVEADDRUSE on TCP listener");
    }
    u_long nonblocking = 1;
    if (ioctlsocket(socket.value, FIONBIO, &nonblocking)) { fail("set nonblocking TCP listener"); }
    if (bind(socket.value, reinterpret_cast<const sockaddr*>(&address), length)) { fail("bind TCP listener"); }
    if (listen(socket.value, network::listen_backlog)) { fail("listen on TCP socket"); }
    return socket;
}

int protect_client_socket(SOCKET socket) noexcept {
#ifdef TCP_MAXRT
    constexpr int tcp_maxrt_option = TCP_MAXRT;
#else
    constexpr int tcp_maxrt_option = 5; // Windows SDK ws2ipdef.h, absent in older MinGW headers.
#endif
    if (!SetHandleInformation(reinterpret_cast<HANDLE>(socket), HANDLE_FLAG_INHERIT, 0)) {
        return static_cast<int>(GetLastError());
    }
    const int buffer = network::socket_buffer_bytes;
    const auto timeout = static_cast<DWORD>(network::tcp_user_timeout.count());
    if (setsockopt(socket, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&buffer), sizeof buffer) ||
        setsockopt(socket, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<const char*>(&buffer), sizeof buffer) ||
        setsockopt(socket, IPPROTO_TCP, tcp_maxrt_option, reinterpret_cast<const char*>(&timeout), sizeof timeout)) {
        return WSAGetLastError();
    }
    return 0;
}

std::string local_endpoint(SOCKET socket) {
    sockaddr_storage address{};
    int length = sizeof address;
    if (getsockname(socket, reinterpret_cast<sockaddr*>(&address), &length)) { return {}; }
    char host[INET6_ADDRSTRLEN]{}, port[6]{};
    if (getnameinfo(reinterpret_cast<const sockaddr*>(&address), length, host, sizeof host,
                    port, sizeof port, NI_NUMERICHOST | NI_NUMERICSERV)) { return {}; }
    if (address.ss_family == AF_INET6) { return std::string("[") + host + "]:" + port; }
    return std::string(host) + ':' + port;
}

struct Peer {
    Socket socket;
    std::string ip;
    unsigned port;
    std::string endpoint;
    std::optional<adcs::Connection> tls;
    bool handshake{}, negotiating{true}, notify_queued{}, notify_received{}, security_counted{};
    OVERLAPPED rx{}, tx{};
    bool reading{}, writing{};
    std::array<char, network::read_buffer_bytes> input{};
    std::size_t received{}, sent{}, commit{};
    std::string wire;
    Clock::time_point accepted, last, received_at{}, output_deadline{Clock::time_point::max()};
    std::optional<Clock::time_point> eof, notify_sent_at;
    bool eof_pending{}, read_after_notify{};
    bool tcp_send_closed{};
    std::optional<Cause> failure;
    std::optional<Event> diagnostic_event;
    adcs::IoResult tls_error{Io::complete};
    int socket_error{};
    adc::StreamDecoder decoder;
    security::TokenBucket bytes;
    security::NegotiationBudget login;
    security::FrameLimiter frames;
    security::FrameDeadline partial;
    network::ClientQueue::Link modified;
    std::optional<PeerDeadlines::iterator> deadline;
    std::uint64_t invalid{}, keepalives{}, received_frames{}, sent_frames{}, account_id{};
    std::uint64_t received_bytes{}, sent_bytes{}, wire_received{}, wire_sent{}, handshake_calls{};

    Peer(Id id, Socket socket, std::string ip, unsigned port, std::string endpoint, Clock::time_point now,
         const security::Limits& limits, const adcs::Context* context)
        : socket(std::move(socket)), ip(std::move(ip)), port(port), endpoint(std::move(endpoint)), handshake(context != nullptr),
          accepted(now), last(now), bytes(limits.input_per_connection),
          login(limits.max_login_bytes, limits.max_login_frames),
          frames(limits.max_frames_per_second, limits.frame_burst), modified{id} {
        if (context) { tls.emplace(*context); }
    }
    ~Peer() { OPENSSL_cleanse(input.data(), input.size()); }

    bool alive() const { return socket.value != INVALID_SOCKET; }
    bool fail(Cause cause, int error = 0) noexcept {
        failure = cause;
        socket_error = error;
        return false;
    }
    bool drain_tls_output() {
        if (tls->drain(wire)) { return true; }
        tls_error = {Io::error, 0, 0, 0, adcs::IoError::internal};
        return false;
    }
    bool receive() {
        rx = {};
        DWORD flags{};
        WSABUF buffer{static_cast<ULONG>(input.size()), input.data()};
        const auto result = WSARecv(socket.value, &buffer, 1, nullptr, &flags, &rx, nullptr);
        const auto error = result == 0 ? 0 : WSAGetLastError();
        reading = error == 0 || error == WSA_IO_PENDING;
        return reading || fail(Cause::tcp_read_error, error);
    }
    bool send() {
        tx = {};
        WSABUF buffer{static_cast<ULONG>(wire.size() - sent), wire.data() + sent};
        const auto result = WSASend(socket.value, &buffer, 1, nullptr, 0, &tx, nullptr);
        const auto error = result == 0 ? 0 : WSAGetLastError();
        writing = error == 0 || error == WSA_IO_PENDING;
        return writing || fail(Cause::write_error, error);
    }
};

struct Totals {
    std::uint64_t accepted{}, rejected{}, closed{}, frames{}, handshakes{}, received{}, sent{}, security_closed{};
    std::uint64_t security_rejected{}, accept_pauses{};
    std::uint64_t reactor_samples{}, reactor_last_ms{}, reactor_max_ms{};
    security::TransportStatistics transport{};
    std::size_t peak{};
};

struct Listener {
    Socket socket;
    bool secure;
};

std::uint64_t time_ms(FILETIME time) noexcept {
    return ((std::uint64_t{time.dwHighDateTime} << 32) | time.dwLowDateTime) / 10'000;
}

adc::LoginLimits with_location(adc::LoginLimits login, network::MaxMindLocation& maxmind,
    std::shared_ptr<admin::LiveHubCommands> owner_commands, const hub::Profile& profile) {
    login.locate_user = [&maxmind](const std::string& address) { return maxmind.lookup(address); };
    login.hub_commands = std::move(owner_commands);
    login.hub_profile = profile;
    return login;
}

#ifdef DC24H_WINDOWS_DATABASE
class LiveModerationCall final {
public:
    bool request(std::function<void(adc::LoginHub&)> action, std::stop_token stop) {
        std::unique_lock lock(mutex_);
        if (job_ || stop.stop_requested()) { return false; }
        const auto deadline = Clock::now() + 1500ms;
        job_.emplace(Job{std::move(action), deadline, {}});
        // Clear the slot under the same lock used for execution.
        struct ClearJob { std::optional<Job>& job; ~ClearJob() { job.reset(); } } clear{job_};
        const auto done = changed_.wait_until(lock, stop, deadline, [&] { return job_->result.has_value(); });
        return done && *job_->result;
    }

    void apply(adc::LoginHub& hub, std::stop_token stop) {
        std::lock_guard lock(mutex_);
        const auto now = Clock::now();
        if (job_ && !job_->result && !stop.stop_requested() && now < job_->deadline) {
            try { job_->action(hub); job_->result = true; }
            catch (...) { job_->result = false; }
            changed_.notify_one();
        }
    }

private:
    struct Job {
        std::function<void(adc::LoginHub&)> action;
        Clock::time_point deadline;
        std::optional<bool> result;
    };
    std::mutex mutex_;
    std::condition_variable_any changed_;
    std::optional<Job> job_;
};
#endif
