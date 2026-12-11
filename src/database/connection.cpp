#include "connection_internal.hpp"

#include <mysql.h>
#include <errmsg.h>
#include <openssl/crypto.h>
#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <future>
#include <limits>
#include <new>
#include <semaphore>
#include <thread>
#include <type_traits>
#include <utility>

namespace dc24h::database {
namespace {
using Clock = std::chrono::steady_clock;

constexpr std::chrono::milliseconds stop_poll_interval{50};
std::atomic<unsigned int> connecting_workers{};

std::uint64_t thread_identity() noexcept {
    static std::atomic<std::uint64_t> next{0};
    thread_local const auto identity = next.fetch_add(1, std::memory_order_relaxed);
    return identity;
}

bool needs_name_lookup(const std::string& host) noexcept {
    in_addr ipv4{};
    in6_addr ipv6{};
    return !host.empty() && ::inet_pton(AF_INET, host.c_str(), &ipv4) != 1 &&
        ::inet_pton(AF_INET6, host.c_str(), &ipv6) != 1;
}

void close_session(MYSQL* handle) noexcept {
    const auto socket = mysql_get_socket(handle);
    if (socket >= 0) { (void)::shutdown(socket, SHUT_RDWR); }
    mysql_close(handle);
}
using Session = std::unique_ptr<MYSQL, decltype(&close_session)>;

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
bool lost(unsigned int code, const char* state) noexcept {
    return code == CR_SERVER_GONE_ERROR || code == CR_SERVER_LOST ||
        code == CR_COMMANDS_OUT_OF_SYNC || code == CR_MALFORMED_PACKET ||
        code == CR_ERR_NET_READ || code == CR_ERR_NET_WRITE || code == CR_ERR_NET_UNCOMPRESS ||
        code == CR_SERVER_LOST_EXTENDED || (state && state[0] == '0' && state[1] == '8');
}
bool uncertain(Operation operation) noexcept {
    return operation == Operation::execute || operation == Operation::fetch || operation == Operation::commit;
}
Error native_error(unsigned int code, const char* state, Operation operation) {
    auto kind = ErrorKind::statement;
    if (lost(code, state)) { kind = ErrorKind::connection; }
    else if (code == 1205 || code == 1213) { kind = ErrorKind::conflict; }
    else if (state && state[0] == '2' && state[1] == '3') { kind = ErrorKind::constraint; }
    return Error(kind, operation, code, kind == ErrorKind::connection && uncertain(operation));
}
void check_parameters(std::string_view sql, const Parameters& parameters) {
    if (sql.empty() || sql.size() > max_sql_bytes || sql.find('\0') != std::string_view::npos || parameters.size() > max_parameters) {
        throw Error(ErrorKind::limit, Operation::prepare);
    }
    std::size_t total = 0;
    for (const auto& parameter : parameters) {
        const auto bytes = std::visit([](const auto& value) -> std::size_t {
            using T = std::decay_t<decltype(value)>;
            if constexpr (std::is_same_v<T, std::string> || std::is_same_v<T, Bytes>) { return value.size(); }
            else if constexpr (std::is_same_v<T, std::nullptr_t>) { return 0; }
            else { return sizeof(value); }
        }, parameter);
        if (bytes > max_parameter_bytes || bytes > max_bound_bytes - total) { throw Error(ErrorKind::limit, Operation::bind); }
        total += bytes;
    }
}
Parameters text_parameters(const std::vector<std::string>& values) {
    if (values.size() > max_parameters) { throw Error(ErrorKind::limit, Operation::bind); }
    std::size_t bytes = 0;
    for (const auto& value : values) {
        if (value.size() > max_parameter_bytes || value.size() > max_bound_bytes - bytes) { throw Error(ErrorKind::limit, Operation::bind); }
        bytes += value.size();
    }
    Parameters result;
    result.reserve(values.size());
    for (const auto& value : values) { result.emplace_back(value); }
    return result;
}
bool transactional_sql(std::string_view sql) noexcept {
    while (!sql.empty() && (sql.front() == ' ' || sql.front() == '\t' || sql.front() == '\r' || sql.front() == '\n')) { sql.remove_prefix(1); }
    const auto upper = [](char c) { return c >= 'a' && c <= 'z' ? static_cast<char>(c - 'a' + 'A') : c; };
    std::size_t end = 0;
    while (end < sql.size() && upper(sql[end]) >= 'A' && upper(sql[end]) <= 'Z') { ++end; }
    const auto word = sql.substr(0, end);
    for (const auto allowed : {"SELECT", "INSERT", "UPDATE", "DELETE", "REPLACE", "WITH"}) {
        const std::string_view name(allowed);
        if (word.size() == name.size() && std::equal(word.begin(), word.end(), name.begin(), [&](char a, char b) { return upper(a) == b; })) { return true; }
    }
    return false;
}

enum class DeferredShape { none, rows, unknown };

DeferredShape deferred_shape(std::string_view sql, bool backslash_escapes) noexcept {
    // Some MariaDB versions send column metadata for DML RETURNING only on
    // execution. Recognize the clause in already server-prepared SQL.
    const auto identifier_byte = [](unsigned char ch) {
        return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
            (ch >= '0' && ch <= '9') || ch >= 128 || ch == '_' || ch == '$';
    };
    const auto keyword = [](std::string_view word, std::string_view upper) {
        return word.size() == upper.size() && std::equal(word.begin(), word.end(), upper.begin(), [](char a, char b) {
            return (a >= 'a' && a <= 'z' ? a - 'a' + 'A' : a) == b;
        });
    };
    bool first = true, can_return = false, in_cte = false;
    unsigned int depth = 0;
    while (!sql.empty()) {
        const char ch = sql.front();
        if (sql.starts_with("/*!") || sql.starts_with("/*M!")) { return DeferredShape::unknown; }
        if (sql.starts_with("/*")) {
            const auto end = sql.find("*/", 2);
            if (end == sql.npos) { break; }
            sql.remove_prefix(end + 2);
        } else if (ch == '#' || (sql.starts_with("--") && sql.size() > 2 && sql[2] <= ' ')) {
            const auto end = sql.find_first_of("\r\n");
            if (end == sql.npos) { break; }
            sql.remove_prefix(end + 1);
        } else if (ch == '\'' || ch == '"' || ch == '`') {
            sql.remove_prefix(1);
            while (!sql.empty()) {
                const char next = sql.front();
                sql.remove_prefix(1);
                if (sql.empty()) { break; }
                if ((backslash_escapes && ch != '`' && next == '\\') || (next == ch && sql.front() == ch)) {
                    sql.remove_prefix(1);
                } else if (next == ch) { break; }
            }
        } else if (identifier_byte(static_cast<unsigned char>(ch))) {
            std::size_t length = 1;
            while (length < sql.size() && identifier_byte(static_cast<unsigned char>(sql[length]))) { ++length; }
            const auto word = sql.substr(0, length);
            sql.remove_prefix(length);
            if (first) {
                if (keyword(word, "CALL") || keyword(word, "EXECUTE") ||
                    (keyword(word, "BEGIN") && sql.find_first_not_of(" \t\r\n;") != sql.npos)) {
                    return DeferredShape::unknown;
                }
                in_cte = keyword(word, "WITH");
            }
            if (depth == 0 && (first || in_cte)) {
                can_return = keyword(word, "INSERT") || keyword(word, "REPLACE") ||
                    keyword(word, "UPDATE") || keyword(word, "DELETE");
                if (can_return) { in_cte = false; }
            }
            if (depth == 0 && can_return && keyword(word, "RETURNING")) { return DeferredShape::rows; }
            if (first && !can_return && !in_cte) { return DeferredShape::none; }
            first = false;
        } else {
            if (ch == '(') { ++depth; }
            if (ch == ')' && depth > 0) { --depth; }
            sql.remove_prefix(1);
        }
    }
    return DeferredShape::none;
}
} // namespace

struct Connection::Impl {
    const std::uint64_t owner{thread_identity()};
    const Options options; // Paths/settings only; never cache the application password.
    MYSQL* handle{};
    Clock::time_point deadline{Clock::time_point::max()};
    bool transaction_active{false}, transaction_failed{false};
    std::atomic<bool> retire_requested{false};
    std::atomic<bool> scope_active{false}; // Survives transport retirement until scope cleanup.
    explicit Impl(const Options& settings) : options(settings) {}
    ~Impl() { retire(); }
    void connect();
    void open_transport();
    [[nodiscard]] Session connect_with_name();
    void retire() noexcept {
        if (handle) { close_session(std::exchange(handle, nullptr)); }
        transaction_active = transaction_failed = false;
    }
    void check_owner(Operation operation) const {
        // Check immutable ownership before touching owner-thread mutable state.
        if (owner != thread_identity()) { throw Error(ErrorKind::wrong_thread, operation); }
    }
    void check(Operation operation, bool allow_failed = false) {
        check_owner(operation);
        if (retire_requested.load() || options.shutdown.stop_requested()) { retire(); }
        if (!handle) { throw Error(ErrorKind::connection, operation); }
        if (transaction_failed && !allow_failed) { throw Error(ErrorKind::transaction, operation); }
    }
    [[noreturn]] void connection_lost(Operation operation, bool started) {
        retire();
        throw Error(ErrorKind::connection, operation, CR_SERVER_LOST, started && uncertain(operation));
    }
    void check_progress(Operation operation, bool started) {
        if (!handle || retire_requested.load() || options.shutdown.stop_requested() || Clock::now() >= deadline) {
            connection_lost(operation, started);
        }
    }
    int events(Operation operation, int wanted) {
        const auto io_timeout = wanted & MYSQL_WAIT_TIMEOUT
            ? Clock::now() + std::chrono::milliseconds(mysql_get_timeout_value_ms(handle))
            : Clock::time_point::max();
        const short events = static_cast<short>((wanted & MYSQL_WAIT_READ ? POLLIN : 0) |
            (wanted & MYSQL_WAIT_WRITE ? POLLOUT : 0) | (wanted & MYSQL_WAIT_EXCEPT ? POLLPRI : 0));
        for (;;) {
            check_progress(operation, true);
            const auto now = Clock::now();
            if (now >= io_timeout) { return MYSQL_WAIT_TIMEOUT; }
            const auto stop_check = options.shutdown.stop_possible() ? now + stop_poll_interval : deadline;
            const auto interval = std::chrono::ceil<std::chrono::milliseconds>(
                std::min({deadline, io_timeout, stop_check}) - now);
            pollfd socket{mysql_get_socket(handle), events, 0};
            const auto ready = ::poll(&socket, 1,
                static_cast<int>(std::max(interval, std::chrono::milliseconds::zero()).count()));
            if (ready < 0 && errno != EINTR) { connection_lost(operation, true); }
            if (ready <= 0) { continue; }
            check_progress(operation, true);
            if (socket.revents & POLLNVAL) { connection_lost(operation, true); }
            if (socket.revents & (POLLERR | POLLHUP)) {
                return wanted & (MYSQL_WAIT_READ | MYSQL_WAIT_WRITE | MYSQL_WAIT_EXCEPT);
            }
            return (socket.revents & POLLIN ? MYSQL_WAIT_READ : 0) |
                (socket.revents & POLLOUT ? MYSQL_WAIT_WRITE : 0) | (socket.revents & POLLPRI ? MYSQL_WAIT_EXCEPT : 0);
        }
    }
    template<class Ret, class Start, class Resume, class Object, class... Args>
    Ret call(Operation operation, Start start, Resume resume, Object* object, Args... args) {
        check_progress(operation, false);
        Ret result{};
        int wanted = start(&result, object, args...);
        while (wanted != 0) { wanted = resume(&result, object, events(operation, wanted)); }
        return result;
    }
    DeferredShape deferred(std::string_view sql) const noexcept {
        unsigned int status{};
        if (mariadb_get_infov(handle, MARIADB_CONNECTION_SERVER_STATUS, &status) != 0) {
            return DeferredShape::unknown;
        }
        return deferred_shape(sql, !(status & SERVER_STATUS_NO_BACKSLASH_ESCAPES));
    }
    void after(Operation operation) {
        check_progress(operation, true);
        unsigned int status{};
        if (mariadb_get_infov(handle, MARIADB_CONNECTION_SERVER_STATUS, &status) != 0) {
            retire(); throw Error(ErrorKind::connection, operation);
        }
        if (!(status & SERVER_STATUS_AUTOCOMMIT) || bool(status & SERVER_STATUS_IN_TRANS) != transaction_active) {
            retire(); throw Error(ErrorKind::transaction, operation);
        }
    }
    void failure(ErrorKind kind) noexcept {
        if (!handle) { return; }
        if (kind == ErrorKind::connection || retire_requested.load()) { retire();return; }
        // Even a result-shape/allocation error may follow successful SQL. Do
        // not retain an unowned transaction or disabled autocommit session.
        unsigned int status{};
        if (mariadb_get_infov(handle, MARIADB_CONNECTION_SERVER_STATUS, &status) != 0 ||
            !(status & SERVER_STATUS_AUTOCOMMIT) || (!transaction_active && (status & SERVER_STATUS_IN_TRANS))) {
            retire();return;
        }
        if (transaction_active) { transaction_failed = true; }
    }
    template<class F> auto run(Operation operation, F&& function) {
        check(operation);
        const detail::OperationBudget budget(*this);
        try { auto result = function(); after(operation); return result; }
        catch (const Error& error) { failure(error.kind()); throw; }
        catch (...) { failure(ErrorKind::statement); throw; }
    }
    void control(std::string_view sql, Operation operation) {
        if (call<int>(operation, mysql_real_query_start, mysql_real_query_cont,
                handle, sql.data(), static_cast<unsigned long>(sql.size())) != 0) {
            throw native_error(mysql_errno(handle), mysql_sqlstate(handle), operation);
        }
    }
    struct Statement {
        Impl& connection;
        MYSQL_STMT* handle{};
        std::vector<MYSQL_BIND> bindings;
        std::vector<unsigned long> lengths;
        std::vector<long long> signed_values;
        std::vector<unsigned long long> unsigned_values;
        char empty{};
        Statement(Impl& state, std::string_view sql, const Parameters& parameters) : connection(state) {
            check_parameters(sql, parameters);
            if (state.transaction_active && !transactional_sql(sql)) { throw Error(ErrorKind::transaction, Operation::prepare); }
            handle = mysql_stmt_init(state.handle);
            if (!handle) { throw Error(ErrorKind::initialization, Operation::prepare); }
            try {
                if (connection.call<int>(Operation::prepare, mysql_stmt_prepare_start, mysql_stmt_prepare_cont,
                        handle, sql.data(), static_cast<unsigned long>(sql.size())) != 0) { fail(Operation::prepare); }
            } catch (...) { close(); throw; }
        }
        void execute(const Parameters& parameters) {
            if (mysql_stmt_param_count(handle) != parameters.size()) { throw Error(ErrorKind::statement, Operation::bind); }
            bindings.resize(parameters.size()); lengths.resize(parameters.size());
            signed_values.resize(parameters.size()); unsigned_values.resize(parameters.size());
            for (std::size_t i = 0; i < parameters.size(); ++i) {
                auto& bind = bindings[i];
                std::visit([&](const auto& value) {
                    using T = std::decay_t<decltype(value)>;
                    if constexpr (std::is_same_v<T, std::nullptr_t>) { bind.buffer_type = MYSQL_TYPE_NULL; }
                    else if constexpr (std::is_same_v<T, std::int64_t> || std::is_same_v<T, std::uint64_t>) {
                        bind.buffer_type = MYSQL_TYPE_LONGLONG;
                        bind.is_unsigned = std::is_same_v<T, std::uint64_t>;
                        if constexpr (std::is_same_v<T, std::int64_t>) {
                            signed_values[i] = static_cast<long long>(value);
                            bind.buffer = &signed_values[i]; bind.buffer_length = sizeof(signed_values[i]);
                        } else {
                            unsigned_values[i] = static_cast<unsigned long long>(value);
                            bind.buffer = &unsigned_values[i]; bind.buffer_length = sizeof(unsigned_values[i]);
                        }
                    } else {
                        bind.buffer_type = std::is_same_v<T, Bytes> ? MYSQL_TYPE_BLOB : MYSQL_TYPE_STRING;
                        lengths[i] = static_cast<unsigned long>(value.size());
                        bind.buffer = value.empty() ? static_cast<void*>(&empty) : const_cast<void*>(static_cast<const void*>(value.data()));
                        bind.buffer_length = lengths[i]; bind.length = &lengths[i];
                    }
                }, parameters[i]);
            }
            if (!bindings.empty() && mysql_stmt_bind_param(handle, bindings.data()) != 0) { fail(Operation::bind); }
            if (connection.call<int>(Operation::execute, mysql_stmt_execute_start, mysql_stmt_execute_cont, handle) != 0) {
                fail(Operation::execute);
            }
        }
        [[noreturn]] void fail(Operation operation) const { throw native_error(mysql_stmt_errno(handle), mysql_stmt_sqlstate(handle), operation); }
        void close() noexcept {
            if (!handle) { return; }
            if (connection.handle) {
                try {
                    const auto status = connection.call<my_bool>(
                        Operation::fetch, mysql_stmt_close_start, mysql_stmt_close_cont, handle);
                    handle = nullptr;
                    if (status != 0) { connection.retire(); }
                } catch (...) { connection.retire(); }
            }
            // Closing the MYSQL handle detaches its statements, which remain
            // our responsibility and can now be freed without socket I/O.
            if (handle) { (void)mysql_stmt_close(std::exchange(handle, nullptr)); }
        }
        ~Statement() { close(); }
        Statement(const Statement&) = delete;
        Statement& operator=(const Statement&) = delete;
    };
};

detail::OperationBudget::OperationBudget(Connection& connection)
    : OperationBudget(*connection.impl_) {}
detail::OperationBudget::OperationBudget(Connection::Impl& impl)
    : deadline_(&impl.deadline) {
    impl.check_owner(Operation::begin);
    previous_ = *deadline_;
    *deadline_ = std::min({previous_, impl.options.deadline, Clock::now() + std::chrono::seconds(impl.options.timeout)});
}
detail::OperationBudget::~OperationBudget() { *deadline_ = previous_; }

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
Connection::Connection(const Options& options) : impl_(std::make_shared<Impl>(options)) {
    validate(options);
    if (!options.enabled) { throw std::invalid_argument("Database is disabled"); }
    impl_->connect();
}
Connection::~Connection() = default;
void Connection::discard() noexcept { impl_->retire(); }
void Connection::reconnect() {
    impl_->check_owner(Operation::connect);
    if (impl_->scope_active.load()) { throw Error(ErrorKind::transaction, Operation::connect); }
    impl_->retire();
    impl_->retire_requested.store(false);
    try { impl_->connect(); }
    catch (...) { impl_->retire(); throw; }
}
void Connection::ping() {
    (void)impl_->run(Operation::ping, [&] {
        if (impl_->call<int>(Operation::ping, mysql_ping_start, mysql_ping_cont, impl_->handle) != 0) {
            throw native_error(mysql_errno(impl_->handle), mysql_sqlstate(impl_->handle), Operation::ping);
        }
        return 0;
    });
}
Execution Connection::execute_prepared(std::string_view sql, const Parameters& parameters) {
    return impl_->run(Operation::execute, [&] {
        Impl::Statement statement(*impl_, sql, parameters);
        if (mysql_stmt_field_count(statement.handle) != 0 || impl_->deferred(sql) != DeferredShape::none) {
            throw Error(ErrorKind::result_shape, Operation::execute);
        }
        statement.execute(parameters);
        if (mysql_stmt_field_count(statement.handle) != 0 || mysql_stmt_more_results(statement.handle)) { throw Error(ErrorKind::result_shape, Operation::execute); }
        const auto affected = mysql_stmt_affected_rows(statement.handle);
        if (affected == std::numeric_limits<my_ulonglong>::max()) { statement.fail(Operation::execute); }
        return Execution{static_cast<std::uint64_t>(affected), static_cast<std::uint64_t>(mysql_stmt_insert_id(statement.handle))};
    });
}
Result Connection::query(std::string_view sql, const Parameters& parameters, QueryLimits limits) {
    return impl_->run(Operation::fetch, [&] {
        validate(limits);
        Impl::Statement statement(*impl_, sql, parameters);
        const auto prepared_count = mysql_stmt_field_count(statement.handle);
        if (!prepared_count && impl_->deferred(sql) != DeferredShape::rows) {
            throw Error(ErrorKind::result_shape, Operation::fetch);
        }
        if (prepared_count > limits.columns) { throw Error(ErrorKind::limit, Operation::fetch); }
        statement.execute(parameters);
        const auto count = mysql_stmt_field_count(statement.handle);
        if (!count) { throw Error(ErrorKind::result_shape, Operation::fetch); }
        if (count > limits.columns) { throw Error(ErrorKind::limit, Operation::fetch); }
        const std::unique_ptr<MYSQL_RES, decltype(&mysql_free_result)> metadata(mysql_stmt_result_metadata(statement.handle), mysql_free_result);
        if (!metadata) { statement.fail(Operation::fetch); }
        const auto* fields = mysql_fetch_fields(metadata.get());
        if (!fields) { throw Error(ErrorKind::result_shape, Operation::fetch); }
        Result result;
        for (unsigned int i = 0; i < count; ++i) {
            if (fields[i].name_length > 1024 || (!fields[i].name && fields[i].name_length)) { throw Error(ErrorKind::limit, Operation::fetch); }
            result.columns.emplace_back(fields[i].name_length ? std::string(fields[i].name, fields[i].name_length) : std::string{});
        }
        struct Column { char empty{}; unsigned long length{}; my_bool is_null{}, error{}; };
        std::vector<Column> columns(count);
        std::vector<MYSQL_BIND> bindings(count);
        for (unsigned int i = 0; i < count; ++i) {
            auto& bind = bindings[i];auto& column = columns[i];
            bind.buffer_type = MYSQL_TYPE_STRING;bind.buffer = &column.empty;bind.buffer_length = 0;
            bind.length = &column.length;bind.is_null = &column.is_null;bind.error = &column.error;
        }
        if (mysql_stmt_bind_result(statement.handle, bindings.data()) != 0) { statement.fail(Operation::bind); }
        std::size_t total = 0;
        for (;;) {
            const auto status = impl_->call<int>(Operation::fetch, mysql_stmt_fetch_start, mysql_stmt_fetch_cont, statement.handle);
            if (status == MYSQL_NO_DATA) { break; }
            if (status != 0 && status != MYSQL_DATA_TRUNCATED) { statement.fail(Operation::fetch); }
            if (result.rows.size() == limits.rows) { throw Error(ErrorKind::limit, Operation::fetch); }
            Row row;
            row.reserve(count);
            for (unsigned int i = 0; i < count; ++i) {
                if (columns[i].is_null) { row.emplace_back(std::nullopt);continue; }
                const auto length = columns[i].length;
                if (length > limits.cell_bytes || length > limits.total_bytes - total) { throw Error(ErrorKind::limit, Operation::fetch); }
                std::string value(length, '\0');
                if (length) {
                    unsigned long actual{};my_bool is_null{}, error{};
                    MYSQL_BIND bind{};
                    bind.buffer_type=MYSQL_TYPE_STRING;bind.buffer=value.data();bind.buffer_length=length;
                    bind.length=&actual;bind.is_null=&is_null;bind.error=&error;
                    if (mysql_stmt_fetch_column(statement.handle, &bind, i, 0) != 0) { statement.fail(Operation::fetch); }
                    if (is_null || error || actual != length) { throw Error(ErrorKind::result_shape, Operation::fetch); }
                }
                total += length;row.emplace_back(std::move(value));
            }
            result.rows.push_back(std::move(row));
        }
        if (mysql_stmt_more_results(statement.handle)) { throw Error(ErrorKind::result_shape, Operation::fetch); }
        return result;
    });
}
void Connection::execute(std::string_view sql, const std::vector<std::string>& parameters) {
    (void)impl_->run(Operation::execute, [&] {
        (void)execute_prepared(sql, text_parameters(parameters));
        return 0;
    });
}
std::optional<std::string> Connection::scalar(std::string_view sql, const std::vector<std::string>& parameters) {
    return impl_->run(Operation::fetch, [&] {
        auto result = query(sql, text_parameters(parameters), QueryLimits{1, 1, 4096, 4096});
        if (result.rows.size() != 1) { throw Error(ErrorKind::result_shape, Operation::fetch); }
        return std::move(result.rows.front().front());
    });
}
bool Connection::in_transaction() const {
    impl_->check(Operation::begin, true);
    impl_->after(Operation::begin); // Also checks Connector/C's in-transaction and autocommit flags.
    return impl_->scope_active.load();
}
Transaction Connection::transaction(Snapshot snapshot) { return Transaction(impl_, snapshot); }

Transaction::Transaction(const std::shared_ptr<Connection::Impl>& impl, Snapshot snapshot) : impl_(impl) {
    impl->check(Operation::begin);
    const detail::OperationBudget budget(*impl);
    if (impl->transaction_active) { throw Error(ErrorKind::transaction, Operation::begin); }
    try {
        impl->control(snapshot == Snapshot::consistent ? "START TRANSACTION WITH CONSISTENT SNAPSHOT" : "START TRANSACTION", Operation::begin);
        impl->transaction_active = true;
        impl->after(Operation::begin);
        impl->scope_active.store(true);
    } catch (...) { impl->retire(); throw; }
}
Transaction::Transaction(Transaction&& other) noexcept : impl_(std::move(other.impl_)), active_(std::exchange(other.active_, false)) {}
void Transaction::commit() {
    const auto impl = impl_.lock();
    if (!impl) { throw Error(ErrorKind::transaction, Operation::commit); }
    impl->check(Operation::commit, true);
    const detail::OperationBudget budget(*impl);
    if (!active_ || !impl->transaction_active || impl->transaction_failed) { throw Error(ErrorKind::transaction, Operation::commit); }
    try {
        impl->control("COMMIT", Operation::commit);
        impl->transaction_active = false;active_ = false;impl->scope_active.store(false);
        impl->after(Operation::commit);
    } catch (...) { impl->retire();active_ = false;impl->scope_active.store(false);throw; }
}
void Transaction::rollback() {
    const auto impl = impl_.lock();
    if (!impl) { throw Error(ErrorKind::transaction, Operation::rollback); }
    impl->check(Operation::rollback, true);
    const detail::OperationBudget budget(*impl);
    if (!active_ || !impl->transaction_active) { throw Error(ErrorKind::transaction, Operation::rollback); }
    try {
        impl->control("ROLLBACK", Operation::rollback);
        impl->transaction_active = impl->transaction_failed = false;active_ = false;impl->scope_active.store(false);
        impl->after(Operation::rollback);
    } catch (...) { impl->retire();active_ = false;impl->scope_active.store(false);throw; }
}
Transaction::~Transaction() {
    if (!active_) { return; }
    const auto impl = impl_.lock();
    if (!impl) { return; } // Connection close already rolled back the server transaction.
    if (impl->owner != thread_identity()) {
        impl->retire_requested.store(true);impl->scope_active.store(false);return;
    }
    try { rollback(); } catch (...) { impl->retire(); }
    impl->scope_active.store(false);
}
} // namespace dc24h::database
