#include "impl.hpp"

namespace dc24h::database {
using namespace connection_detail;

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

} // namespace dc24h::database
