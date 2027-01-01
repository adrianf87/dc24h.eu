#pragma once

#include "dc24h/network/tcp_server.hpp"
#include "dc24h/logging/logger.hpp"
#include "dc24h/adc/parser.hpp"
#include "dc24h/adc/login.hpp"
#include "dc24h/adcs/tls.hpp"
#include "../client_interest.hpp"
#include "../maxmind_location.hpp"

#include <arpa/inet.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <condition_variable>
#include <exception>
#include <limits>
#include <map>
#include <memory>
#include <new>
#include <optional>
#include <stdexcept>
#include <system_error>
#include <unordered_map>
#include <utility>

#include "socket.hpp"

namespace dc24h::network::tcp_detail {

using Clock = std::chrono::steady_clock;
inline constexpr std::chrono::seconds drain_budget{2};
inline constexpr std::chrono::milliseconds shutdown_alert_grace{250};
inline constexpr std::chrono::seconds accept_retry_delay{1};
inline constexpr std::chrono::milliseconds accept_throttle_delay{20};
inline constexpr int read_budget = 8;
inline constexpr std::size_t max_listeners = 16;
static_assert(security::min_input_burst == adc::max_frame_bytes + 1);
using Event = logging::ConnectionEvent;
using logging::JsonCategory;
using Cause = users::CloseCause;

inline constexpr int epoll_batch = 64;
inline constexpr int tls_batch = 16;
inline constexpr int scheduler_batch = 128;
inline constexpr int accept_batch = 64;

// Inline links keep one queue entry per client and allow constant-time removal
// on disconnect, including when a token has not reached the front yet.
class ClientQueue final {
public:
    struct Link {
        std::uint64_t token{};
        Link* next{};
        Link* previous{};
    };

    ClientQueue() noexcept { end_.next = end_.previous = &end_; }
    ClientQueue(const ClientQueue&) = delete;
    ClientQueue& operator=(const ClientQueue&) = delete;

    void push(Link& link) noexcept {
        if (link.next) { return; }
        link.next = &end_;
        link.previous = end_.previous;
        link.previous->next = &link;
        end_.previous = &link;
    }
    static void erase(Link& link) noexcept {
        if (!link.next) { return; }
        link.previous->next = link.next;
        link.next->previous = link.previous;
        link.next = link.previous = nullptr;
    }
    [[nodiscard]] bool empty() const noexcept { return end_.next == &end_; }
    [[nodiscard]] std::optional<std::uint64_t> pop() noexcept {
        if (empty()) { return std::nullopt; }
        auto& link = *end_.next;
        erase(link);
        return link.token;
    }

private:
    Link end_;
};

using Deadlines = std::multimap<Clock::time_point, std::uint64_t>;
inline constexpr auto no_deadline = Clock::time_point::max();

struct ClientDeadlines {
    Clock::time_point terminal{no_deadline}, handshake{no_deadline}, partial{no_deadline};
    Clock::time_point login{no_deadline}, idle{no_deadline}, output{no_deadline};

    [[nodiscard]] Clock::time_point next() const noexcept {
        return std::min({terminal, handshake, partial, login, idle, output});
    }
};

struct Connection {
    Connection(std::uint64_t token, Clock::time_point admitted, std::string_view key,
               std::unique_ptr<adcs::Connection> secure, const security::Limits& limits)
        : last_activity(admitted), tls(std::move(secure)), tls_ready(!tls), peer_key(key),
          frame_budget(limits.max_frames_per_second, limits.frame_burst), byte_budget(limits.input_per_connection),
          negotiation(limits.max_login_bytes, limits.max_login_frames),
          modified{token}, buffered{token} {}
    ~Connection();
    void clear_input(std::size_t bytes) noexcept;

    Fd fd;
    Clock::time_point last_activity;
    adc::StreamDecoder decoder;
    std::unique_ptr<adcs::Connection> tls;
    bool tls_ready{true};
    bool input_wants_write{false};
    std::string peer_key;
    security::FrameDeadline frame_deadline;
    std::size_t invalid_frames{0};
    security::FrameLimiter frame_budget;
    security::TokenBucket byte_budget;
    bool security_violation{false};
    std::optional<adcs::IoStatus> write_wait;
    std::array<char, read_buffer_bytes> input{};
    std::optional<Clock::time_point> output_progress;
    std::uint32_t interest{ClientInterest::input};
    bool security_counted{false};
    security::NegotiationBudget negotiation;
    bool negotiation_violation{false};
    bool identity_violation{false};
    unsigned peer_port{};
    std::string local_endpoint{};
    std::uint64_t account_id{};
    std::uint64_t received{}, sent{};
    std::uint64_t received_frames{}, sent_frames{}, keepalives{};
    int socket_error{};
    int tls_error{};
    unsigned long openssl_error{};
    adcs::IoError tls_error_kind{};
    std::uint64_t handshake_calls{};
    std::optional<adcs::IoStatus> tls_close_wait{};
    std::optional<Clock::time_point> tls_close_sent_at;
    bool tls_close_notify_received{};
    ClientInterest readiness;
    bool hung_up{};
    bool socket_failed{};
    std::optional<Clock::time_point> tcp_eof;
    ClientQueue::Link modified, buffered;
    Deadlines::iterator deadline;
};

using Connections = std::unordered_map<std::uint64_t, Connection>;

struct ClientAdmission {
    security::PeerLimiter& limiter;
    const std::string& peer;
    int epoll_fd, fd;
    Connections& connections;
    Deadlines& deadlines;
    bool tls_handshake;
    std::optional<Connections::iterator> transport;
    bool watched{}, indexed{}, committed{};

    ~ClientAdmission() {
        if (committed) { return; }
        if (transport) {
            if (indexed) { deadlines.erase((*transport)->second.deadline); }
            connections.erase(*transport);
        }
        if (watched) { (void)::epoll_ctl(epoll_fd, EPOLL_CTL_DEL, fd, nullptr); }
        limiter.cancel_admission(peer, tls_handshake);
    }
};

// Diagnostics for the epoll transport.
void log_adc_input(logging::Logger& logger, std::string_view event, std::uint64_t id, const Connection& connection,
                   std::size_t bytes, std::string_view reason = {}) noexcept;

} // namespace dc24h::network::tcp_detail

namespace dc24h::network {
struct TcpServer::ModerationJob {
    std::function<void(adc::LoginHub&)> action;
    const tcp_detail::Clock::time_point deadline{tcp_detail::Clock::now() + std::chrono::milliseconds(1500)};
    std::mutex mutex;
    std::condition_variable done;
    bool completed{false};
    bool cancelled{false};
    explicit ModerationJob(std::function<void(adc::LoginHub&)> operation) : action(std::move(operation)) {}
};
} // namespace dc24h::network
