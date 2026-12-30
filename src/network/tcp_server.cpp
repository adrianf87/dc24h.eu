#include "tcp_server/internal.hpp"

namespace dc24h::network {
using namespace tcp_detail;

TcpServer::TcpServer(logging::Logger& logger, Options options)
    : logger_(logger), options_(std::move(options)), pending_bans_(options_.bans),
      pending_authentication_(options_.authentication) {
    if ((options_.listeners.empty() && options_.tls_listeners.empty()) ||
        options_.listeners.size() + options_.tls_listeners.size() > max_listeners ||
        options_.max_connections == 0 || options_.max_connections > 65535 ||
        options_.idle_timeout < std::chrono::seconds::zero() || options_.idle_timeout > max_idle_timeout) {
        throw std::invalid_argument("Invalid TCP limits (listeners 1..16, connections 1..65535, idle 0..86400s)");
    }
    if (options_.tls_listeners.empty() ?
        (!options_.tls_certificate.empty() || !options_.tls_private_key.empty()) :
        (options_.tls_certificate.empty() || options_.tls_private_key.empty())) {
        throw std::invalid_argument("ADCS needs both TLS certificate and private key with a TLS listener");
    }
    security::validate(options_.security);
    security::validate(options_.authentication_limits);
    security::validate(options_.roles);
    chat::validate_settings(options_.chat);
    search::validate_security(options_.search);
    transfers::validate_limits(options_.transfers.flood);
    users::validate(options_.users);
    if (!adc::valid_client_output_bytes(options_.output_per_client_bytes)) {
        throw std::invalid_argument("Invalid per-client output budget");
    }
    for (const auto& endpoint : options_.listeners) {
        socklen_t size{};
        (void)socket_address(endpoint, size);
    }
    for (const auto& endpoint : options_.tls_listeners) {
        socklen_t size{};
        (void)socket_address(endpoint, size);
    }
    wake_fd_ = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (wake_fd_ == -1) { system_failure("eventfd"); }
}

TcpServer::~TcpServer() { ::close(wake_fd_); }

void TcpServer::request_stop() noexcept {
    if (stop_.request_stop()) { wake_reactor(); }
}
void TcpServer::wake_reactor() noexcept {
    const std::uint64_t value = 1;
    // EAGAIN means a wakeup is already queued. The eventfd stays valid until join.
    while (::write(wake_fd_, &value, sizeof(value)) == -1 && errno == EINTR) {}
}

} // namespace dc24h::network
