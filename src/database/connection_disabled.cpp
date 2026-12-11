#include "connection_internal.hpp"

#include <utility>

namespace dc24h::database {
namespace {
[[noreturn]] void unavailable() {
    throw std::runtime_error("Database support is disabled in this build");
}
} // namespace

Connection::Connection(const Options& options) {
    validate(options);
    unavailable();
}
Connection::~Connection() = default;
void Connection::discard() noexcept {}
void Connection::ping() { unavailable(); }
void Connection::reconnect() { unavailable(); }
Execution Connection::execute_prepared(std::string_view, const Parameters&) { unavailable(); }
Result Connection::query(std::string_view, const Parameters&, QueryLimits) { unavailable(); }
bool Connection::in_transaction() const { unavailable(); }
Transaction Connection::transaction(Snapshot) { unavailable(); }
void Connection::execute(std::string_view, const std::vector<std::string>&) { unavailable(); }
std::optional<std::string> Connection::scalar(std::string_view, const std::vector<std::string>&) { unavailable(); }

Transaction::Transaction(Transaction&& other) noexcept
    : impl_(std::move(other.impl_)), active_(std::exchange(other.active_, false)) {}
Transaction::~Transaction() = default;
void Transaction::commit() { unavailable(); }
void Transaction::rollback() { unavailable(); }

detail::OperationBudget::OperationBudget(Connection&) { unavailable(); }
detail::OperationBudget::~OperationBudget() = default;
} // namespace dc24h::database
