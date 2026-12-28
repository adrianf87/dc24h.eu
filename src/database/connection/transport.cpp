#include "impl.hpp"

namespace dc24h::database::connection_detail {

namespace {
std::atomic<unsigned int> connecting_workers{};

bool needs_name_lookup(const std::string& host) noexcept {
    in_addr ipv4{};
    in6_addr ipv6{};
    return !host.empty() && ::inet_pton(AF_INET, host.c_str(), &ipv4) != 1 &&
        ::inet_pton(AF_INET6, host.c_str(), &ipv6) != 1;
}

void library() {
    struct Runtime {
        Runtime() { if (mysql_library_init(0, nullptr, nullptr) != 0) { throw Error(ErrorKind::initialization, Operation::connect); } }
        ~Runtime() {
            // A timed-out DNS call inside Connector/C may still be returning
            // when the process exits. Leave cleanup to process teardown then.
            if (connecting_workers.load() == 0) { mysql_library_end(); }
        }
    };
    // C++ serializes initialization before any of this module's mysql_init calls.
    // All connection-owning threads must finish before process/static teardown.
    static const Runtime runtime;
    (void)runtime;
}
} // namespace

void close_session(MYSQL* handle) noexcept {
    const auto socket = mysql_get_socket(handle);
#ifdef _WIN32
    if (socket != INVALID_SOCKET) { (void)::shutdown(socket, SD_BOTH); }
#else
    if (socket >= 0) { (void)::shutdown(socket, SHUT_RDWR); }
#endif
    mysql_close(handle);
}

} // namespace dc24h::database::connection_detail

namespace dc24h::database {
using namespace connection_detail;

void Connection::Impl::open_transport() {
    const auto total_deadline = deadline;
    const auto timeouts = effective_timeouts(options);
    deadline = std::min(deadline, Clock::now() + std::chrono::seconds(timeouts.connect));
    const bool use_tcp = !options.host.empty();
    const auto port = use_tcp ? options.port : 0u;
    const auto* host = use_tcp ? options.host.c_str() : "localhost";
    const auto* socket = use_tcp ? nullptr : options.socket.c_str();
    auto password = [&] {
        try { return read_password(options.password_file); }
        catch (const std::bad_alloc&) { throw; }
        catch (const std::exception&) { throw Error(ErrorKind::credentials, Operation::connect); }
    }();
    struct Erase { std::string& value; ~Erase() { OPENSSL_cleanse(value.data(), value.size()); } } erase{password};
    handle = mysql_init(nullptr);
    if (!handle) { throw Error(ErrorKind::initialization, Operation::connect); }
    const auto option = [&](mysql_option key, const void* value) {
        if (mysql_optionsv(handle, key, value) != 0) { throw Error(ErrorKind::initialization, Operation::connect); }
    };
    const my_bool off = 0;
    const unsigned int local_infile = 0, protocol = use_tcp ? MYSQL_PROTOCOL_TCP : MYSQL_PROTOCOL_SOCKET;
    option(MYSQL_OPT_CONNECT_TIMEOUT, &timeouts.connect);
    option(MYSQL_OPT_READ_TIMEOUT, &timeouts.read);
    option(MYSQL_OPT_WRITE_TIMEOUT, &timeouts.write);
    option(MYSQL_OPT_PROTOCOL, &protocol);
    option(MYSQL_OPT_RECONNECT, &off);
    option(MYSQL_OPT_SSL_ENFORCE, &off);
    option(MYSQL_OPT_LOCAL_INFILE, &local_infile);
    option(MYSQL_SET_CHARSET_NAME, "utf8mb4");
    option(MYSQL_OPT_NONBLOCK, nullptr);
    if (!call<MYSQL*>(Operation::connect, mysql_real_connect_start, mysql_real_connect_cont,
            handle, host, options.user.c_str(), password.c_str(), options.name.c_str(), port, socket, 0UL)) {
        throw Error(ErrorKind::connection, Operation::connect, mysql_errno(handle));
    }
    check_progress(Operation::connect, true);
    deadline = total_deadline;
}

Session Connection::Impl::connect_with_name() {
    // Connector/C resolves hostnames synchronously. Hand off only a completed
    // transport so it can retain the original server name for TLS verification.
    using Slots = std::counting_semaphore<8>;
    static auto* const slots = new Slots(8);
    if (!slots->try_acquire()) { throw Error(ErrorKind::connection, Operation::connect, CR_UNKNOWN_HOST); }
    ++connecting_workers;
    const auto release = [](Slots* available) noexcept {
        --connecting_workers;
        available->release();
    };
    std::unique_ptr<Slots, decltype(release)> slot(slots);
    auto settings = options;
    settings.deadline = std::min(deadline, Clock::now() + std::chrono::seconds(effective_timeouts(options).connect));
    const auto connect_deadline = settings.deadline;
    std::promise<Session> promise;
    auto result = promise.get_future();
    try {
        std::thread([settings = std::move(settings), promise = std::move(promise), slot = std::move(slot)]() mutable {
            (void)slot;
            struct EndThread { ~EndThread() { mysql_thread_end(); } } end_thread;
            auto completion = std::move(promise);
            try {
                Impl provisional(settings);
                const detail::OperationBudget budget(provisional);
                provisional.open_transport();
                completion.set_value(Session(std::exchange(provisional.handle, nullptr), close_session));
            } catch (...) { completion.set_exception(std::current_exception()); }
        }).detach();
    } catch (const std::system_error&) {
        throw Error(ErrorKind::initialization, Operation::connect);
    }
    while (!options.shutdown.stop_requested() && Clock::now() < connect_deadline) {
        if (result.wait_until(std::min(connect_deadline, Clock::now() + stop_poll_interval)) == std::future_status::ready) {
            auto connected = result.get();
            if (!options.shutdown.stop_requested() && Clock::now() < connect_deadline) { return connected; }
            break;
        }
    }
    throw Error(ErrorKind::connection, Operation::connect, CR_SERVER_LOST);
}

void Connection::Impl::connect() {
    if (options.shutdown.stop_requested()) { throw Error(ErrorKind::connection, Operation::connect); }
    const detail::OperationBudget budget(*this);
    library();
    if (needs_name_lookup(options.host)) {
        if (mysql_thread_init() != 0) { throw Error(ErrorKind::initialization, Operation::connect); }
        handle = connect_with_name().release();
    } else {
        open_transport();
    }
    if (call<int>(Operation::connect, mysql_set_character_set_start, mysql_set_character_set_cont, handle, "utf8mb4") != 0 ||
        call<my_bool>(Operation::connect, mysql_autocommit_start, mysql_autocommit_cont, handle, static_cast<my_bool>(1)) != 0) {
        throw Error(ErrorKind::connection, Operation::connect, mysql_errno(handle));
    }
    after(Operation::connect);
}

} // namespace dc24h::database

