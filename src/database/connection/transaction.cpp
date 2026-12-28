#include "impl.hpp"

namespace dc24h::database {
using namespace connection_detail;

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
        if (snapshot != Snapshot::ordinary) {
            impl->control("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ", Operation::begin);
        }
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
