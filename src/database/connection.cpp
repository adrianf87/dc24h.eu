#include "connection/impl.hpp"

namespace dc24h::database {
using namespace connection_detail;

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

} // namespace dc24h::database
