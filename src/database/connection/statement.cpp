#include "impl.hpp"

namespace dc24h::database {
using namespace connection_detail;

Connection::Impl::Statement::Statement(Impl& state, std::string_view sql, const Parameters& parameters) : connection(state) {
    check_parameters(sql, parameters);
    if (state.transaction_active && !transactional_sql(sql)) { throw Error(ErrorKind::transaction, Operation::prepare); }
    handle = mysql_stmt_init(state.handle);
    if (!handle) { throw Error(ErrorKind::initialization, Operation::prepare); }
    try {
        if (connection.call<int>(Operation::prepare, mysql_stmt_prepare_start, mysql_stmt_prepare_cont,
                handle, sql.data(), static_cast<unsigned long>(sql.size())) != 0) { fail(Operation::prepare); }
    } catch (...) { close(); throw; }
}
void Connection::Impl::Statement::execute(const Parameters& parameters) {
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
[[noreturn]] void Connection::Impl::Statement::fail(Operation operation) const { throw native_error(mysql_stmt_errno(handle), mysql_stmt_sqlstate(handle), operation); }
void Connection::Impl::Statement::close() noexcept {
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
Connection::Impl::Statement::~Statement() { close(); }

} // namespace dc24h::database
