#include "dc24h/network/tcp_server.hpp"
#include "dc24h/logging/logger.hpp"
#include "dc24h/adc/parser.hpp"
#include "dc24h/adc/login.hpp"
#include "dc24h/adcs/tls.hpp"
#include "client_interest.hpp"
#include "maxmind_location.hpp"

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

namespace dc24h::network {
namespace {
using Clock = std::chrono::steady_clock;
constexpr std::chrono::seconds drain_budget{2};
constexpr std::chrono::milliseconds shutdown_alert_grace{250};
constexpr std::chrono::seconds accept_retry_delay{1};
constexpr std::chrono::milliseconds accept_throttle_delay{20};
constexpr int read_budget = 8;
constexpr std::size_t max_listeners = 16;
static_assert(security::min_input_burst == adc::max_frame_bytes + 1);
using Event = logging::ConnectionEvent;
using logging::JsonCategory;
using Cause = users::CloseCause;
constexpr std::array close_events{
    std::pair{Cause::protocol_rejected,Event::login_rejected},
    std::pair{Cause::peer_status,Event::peer_status}, std::pair{Cause::peer_closed,Event::peer_closed},
    std::pair{Cause::tls_handshake_failed,Event::tls_handshake_failed}, std::pair{Cause::tls_closed,Event::tls_closed},
    std::pair{Cause::tls_read_error,Event::tls_read_error}, std::pair{Cause::tcp_read_error,Event::tcp_read_error},
    std::pair{Cause::socket_error,Event::socket_error}, std::pair{Cause::write_error,Event::write_error},
    std::pair{Cause::shutdown,Event::shutdown}, std::pair{Cause::login_timeout,Event::login_timeout},
    std::pair{Cause::idle_timeout,Event::idle_timeout}, std::pair{Cause::handshake_timeout,Event::handshake_timeout},
    std::pair{Cause::partial_frame_timeout,Event::partial_frame_timeout}, std::pair{Cause::output_timeout,Event::output_timeout},
    std::pair{Cause::output_limit,Event::output_limit}, std::pair{Cause::security_quota,Event::security_quota},
    std::pair{Cause::negotiation_limit,Event::negotiation_limit}, std::pair{Cause::identity_limit,Event::identity_limit},
    std::pair{Cause::authentication_revoked,Event::authentication_revoked},
    std::pair{Cause::kicked,Event::kicked},
    std::pair{Cause::banned,Event::banned},
    std::pair{Cause::pinger_complete,Event::pinger_complete},
    std::pair{Cause::authentication_limit,Event::authentication_limit},
    std::pair{Cause::close_timeout,Event::close_timeout}, std::pair{Cause::internal_error,Event::socket_error}
};
Cause session_cause(Event event) noexcept {
    if (event == Event::adc_parser_allocation) { return Cause::internal_error; }
    for (const auto& [cause,value] : close_events) { if (value==event) { return cause; } }
    return Cause::internal_error;
}
Event session_event(std::optional<Cause> cause) noexcept {
    for (const auto& [value,event] : close_events) { if (cause==value) { return event; } }
    return Event::login_rejected;
}

class Fd final {
public:
    explicit Fd(int value = -1) noexcept : value_(value) {}
    ~Fd() { if (value_ >= 0) { ::close(value_); } }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    Fd(Fd&& other) noexcept : value_(std::exchange(other.value_, -1)) {}
    Fd& operator=(Fd&& other) noexcept {
        if (this != &other) {
            if (value_ >= 0) { ::close(value_); }
            value_ = std::exchange(other.value_, -1);
        }
        return *this;
    }
    [[nodiscard]] int get() const noexcept { return value_; }
private:
    int value_;
};

[[noreturn]] void system_failure(const char* operation) {
    throw std::system_error(errno, std::generic_category(), operation);
}

sockaddr_storage socket_address(const Endpoint& endpoint, socklen_t& size) {
    if (endpoint.address.find('\0') != std::string::npos) {
        throw std::invalid_argument("Listener address must not contain NUL bytes");
    }
    sockaddr_storage storage{};
    auto* ipv4 = reinterpret_cast<sockaddr_in*>(&storage);
    if (::inet_pton(AF_INET, endpoint.address.c_str(), &ipv4->sin_addr) == 1) {
        ipv4->sin_family = AF_INET;
        ipv4->sin_port = htons(endpoint.port);
        size = sizeof(sockaddr_in);
        return storage;
    }
    auto* ipv6 = reinterpret_cast<sockaddr_in6*>(&storage);
    if (::inet_pton(AF_INET6, endpoint.address.c_str(), &ipv6->sin6_addr) == 1) {
        if (IN6_IS_ADDR_V4MAPPED(&ipv6->sin6_addr)) {
            throw std::invalid_argument("Use an IPv4 listener for an IPv4-mapped address");
        }
        ipv6->sin6_family = AF_INET6;
        ipv6->sin6_port = htons(endpoint.port);
        size = sizeof(sockaddr_in6);
        return storage;
    }
    throw std::invalid_argument("Listener address must be a numeric IPv4 or IPv6 address");
}

std::string bound_address(int fd) {
    sockaddr_storage storage{};
    socklen_t size = sizeof(storage);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&storage), &size) == -1) {
        system_failure("getsockname");
    }
    std::array<char, INET6_ADDRSTRLEN> text{};
    const bool ipv6 = storage.ss_family == AF_INET6;
    const auto* v4 = reinterpret_cast<const sockaddr_in*>(&storage);
    const auto* v6 = reinterpret_cast<const sockaddr_in6*>(&storage);
    const void* address = ipv6 ? static_cast<const void*>(&v6->sin6_addr)
                               : static_cast<const void*>(&v4->sin_addr);
    if (::inet_ntop(storage.ss_family, address, text.data(), text.size()) == nullptr) {
        system_failure("inet_ntop");
    }
    const auto port = ntohs(ipv6 ? v6->sin6_port : v4->sin_port);
    return (ipv6 ? "[" + std::string(text.data()) + "]" : std::string(text.data())) +
           ":" + std::to_string(port);
}

int add_watch(int epoll_fd, int fd, std::uint64_t token, std::uint32_t flags) noexcept {
    epoll_event event{};
    event.events = flags;
    event.data.u64 = token;
    return ::epoll_ctl(epoll_fd, EPOLL_CTL_ADD, fd, &event) == -1 ? errno : 0;
}

void watch(int epoll_fd, int fd, std::uint64_t token, std::uint32_t flags) {
    if (const auto error = add_watch(epoll_fd, fd, token, flags)) {
        throw std::system_error(error, std::generic_category(), "epoll_ctl ADD");
    }
}

bool watch_resource_error(int error) noexcept { return error == ENOMEM || error == ENOSPC; }

void update_client_interest(int epoll_fd, int fd, std::uint64_t token, std::uint32_t interest) {
    epoll_event event{};
    event.events = interest;
    event.data.u64 = token;
    if (::epoll_ctl(epoll_fd, EPOLL_CTL_MOD, fd, &event) == -1) {
        system_failure("epoll_ctl MOD");
    }
}

// Canonical identities are used only by the in-memory admission limiter.
std::string peer_identity(const sockaddr_storage& address) {
    std::array<char, INET6_ADDRSTRLEN> text{};
    int family = address.ss_family;
    const void* bytes = nullptr;
    if (family == AF_INET) {
        bytes = &reinterpret_cast<const sockaddr_in*>(&address)->sin_addr;
    } else if (family == AF_INET6) {
        const auto& ipv6 = reinterpret_cast<const sockaddr_in6*>(&address)->sin6_addr;
        if (IN6_IS_ADDR_V4MAPPED(&ipv6)) { family = AF_INET; bytes = &ipv6.s6_addr[12]; }
        else { bytes = &ipv6; }
    } else { throw std::runtime_error("Unsupported peer address family"); }
    if (::inet_ntop(family, bytes, text.data(), text.size()) == nullptr) { system_failure("inet_ntop peer"); }
    return std::string(family == AF_INET ? "4:" : "6:") + text.data();
}

std::string_view peer_ipv6_prefix(const sockaddr_storage& address) noexcept {
    if (address.ss_family != AF_INET6) { return {}; }
    const auto& ip = reinterpret_cast<const sockaddr_in6*>(&address)->sin6_addr;
    if (IN6_IS_ADDR_V4MAPPED(&ip)) { return {}; }
    return {reinterpret_cast<const char*>(ip.s6_addr), 8};
}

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
constexpr auto no_deadline = Clock::time_point::max();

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
unsigned peer_port(const sockaddr_storage& remote) noexcept {
    return remote.ss_family == AF_INET
        ? ntohs(reinterpret_cast<const sockaddr_in*>(&remote)->sin_port)
        : ntohs(reinterpret_cast<const sockaddr_in6*>(&remote)->sin6_port);
}
void log_adc_input(logging::Logger& logger, std::string_view event, std::uint64_t id, const Connection& connection,
                   std::size_t bytes, std::string_view reason = {}) noexcept {
    logger.event_json(JsonCategory::adc, event, {
        {"connection_id", id}, {"transport", connection.tls ? "ADCS" : "ADC"},
        {"frame_bytes", bytes}, {"reason", reason},
    });
}
} // namespace

bool protect_tcp_socket(int fd, std::chrono::milliseconds user_timeout) noexcept {
    if (fd < 0) { return false; }
    const auto milliseconds = user_timeout.count();
    if (milliseconds < 1 || milliseconds > 86400000) { return false; }
    const int buffer = socket_buffer_bytes;
    if (::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buffer, sizeof(buffer)) != 0) { return false; }
    if (::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buffer, sizeof(buffer)) != 0) { return false; }
    const auto timeout = static_cast<unsigned int>(milliseconds);
    return ::setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &timeout, sizeof(timeout)) == 0;
}

Endpoint parse_endpoint(std::string_view text) {
    const bool bracketed = text.starts_with('[');
    const auto separator = bracketed ? text.find("]:") : text.find(':');
    if (separator == std::string_view::npos || separator == 0 ||
        (bracketed && separator == 1)) {
        throw std::invalid_argument("Expected IPv4:port or [IPv6]:port");
    }
    const auto address = bracketed ? text.substr(1, separator - 1) : text.substr(0, separator);
    const auto port_text = text.substr(separator + (bracketed ? 2 : 1));
    unsigned int port{};
    const auto [end, error] = std::from_chars(port_text.data(), port_text.data() + port_text.size(), port);
    if (error != std::errc{} || end != port_text.data() + port_text.size() || port > 65535) {
        throw std::invalid_argument("Listener port must be an integer from 0 to 65535");
    }
    Endpoint endpoint{std::string(address), static_cast<std::uint16_t>(port)};
    socklen_t size{};
    const auto storage = socket_address(endpoint, size);
    if ((storage.ss_family == AF_INET6) != bracketed) {
        throw std::invalid_argument("Use brackets only for IPv6 listeners");
    }
    return endpoint;
}

TcpServer::TcpServer(logging::Logger& logger, Options options)
    : logger_(logger), options_(std::move(options)), pending_bans_(options_.bans) {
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

std::optional<hublist::Statistics> TcpServer::hublist_statistics(
    const std::shared_ptr<const hublist::Settings>& settings) const {
    const std::lock_guard lock(hublist_mu_);
    return sampled_hublist_ == settings ? std::optional(hublist_statistics_) : std::nullopt;
}

void TcpServer::request_stop() noexcept {
    if (!stop_.request_stop()) { return; }
    const std::uint64_t value = 1;
    // EAGAIN means a wakeup is already queued. The eventfd stays valid until join.
    while (::write(wake_fd_, &value, sizeof(value)) == -1 && errno == EINTR) {}
}

struct TcpServer::KickJob {
    admin::VerifiedKickActor actor;
    std::uint64_t target;
    std::string reason;
    std::mutex mutex;
    std::condition_variable done;
    std::optional<admin::KickError> result;
    bool cancelled{false};
    KickJob(admin::VerifiedKickActor a,std::uint64_t t,std::string_view r):actor(a),target(t),reason(r){}
};

std::optional<admin::KickError> TcpServer::request_kick(admin::VerifiedKickActor actor,std::uint64_t target,
                                                       std::string_view reason) {
    if(!listeners_started()){return std::nullopt;}
    if(reason.size()>admin::max_kick_reason_bytes){return admin::KickError::invalid_reason;}
    auto job=std::make_shared<KickJob>(actor,target,reason);
    {
        std::lock_guard lock(kick_mu_);
        if(kick_job_||!listeners_started()){return std::nullopt;}
        kick_job_=job;
    }
    std::unique_lock lock(job->mutex);
    if(!job->done.wait_for(lock,std::chrono::milliseconds(1500),[&]{return job->result.has_value()||job->cancelled;})){
        job->cancelled=true; // cancellation precedes execution under this same lock
        return std::nullopt;
    }
    return job->result;
}

void TcpServer::note_ban_refresh(bool success) noexcept {
    auto& counter=success?ban_reads_:ban_failures_;
    if(counter.load()!=std::numeric_limits<std::uint64_t>::max()){counter.fetch_add(1);}
    if(success){ban_last_success_.store(bans::Directory::now());}
    ban_degraded_.store(!success);
}

void TcpServer::publish_bans(std::shared_ptr<const bans::Directory> policy) noexcept {
    if(policy){std::atomic_store(&pending_bans_,std::move(policy));}
}

Statistics TcpServer::statistics() const noexcept {
    Statistics result{active_.load(), accepted_.load(), rejected_.load(), received_bytes_.load(),
            adc_frames_.load(), adc_unknown_.load(), adc_invalid_.load(), adc_keepalives_.load(),
            adcs_handshakes_.load(), adcs_incomplete_.load(),
            security_rejected_.load(), security_closed_.load(), closed_.load(), sent_bytes_.load(),
            peak_connections_.load(), online_users_.load(), peak_online_users_.load(), successful_logins_.load()};
    result.sessions_accepted = sessions_accepted_.load();
    result.sessions_negotiating = sessions_negotiating_.load();
    result.sessions_identified = sessions_identified_.load();
    result.sessions_ready = sessions_ready_.load();
    result.sessions_closing = sessions_closing_.load();
    result.sessions_closed = sessions_closed_.load();
    result.sessions_created = sessions_created_.load();
    result.sessions_completed = sessions_completed_.load();
    result.login_samples = login_samples_.load();
    result.login_last_ms = login_last_ms_.load();
    result.login_max_ms = login_max_ms_.load();
    result.reactor_samples = reactor_samples_.load();
    result.reactor_last_ms = reactor_last_ms_.load();
    result.reactor_max_ms = reactor_max_ms_.load();
    for (std::size_t i = 0; i < chat_statistics_.size(); ++i) { result.chat.values[i] = chat_statistics_[i].load(); }
    for(std::size_t i=0;i<search_statistics_.size();++i){result.search.values[i]=search_statistics_[i].load();}
    result.search.tracked_searches=tracked_searches_.load();
    for(std::size_t i=0;i<transfer_statistics_.size();++i){result.transfers.values[i]=transfer_statistics_[i].load();}
    for(std::size_t i=0;i<kick_statistics_.size();++i){result.kick.values[i]=kick_statistics_[i].load();}
    for(std::size_t i=0;i<mute_statistics_.size();++i){result.mute.values[i]=mute_statistics_[i].load();}
    result.ban_refresh={bool(options_.bans),ban_degraded_.load(),ban_reads_.load(),ban_failures_.load(),ban_applied_.load(),ban_closed_.load(),ban_last_success_.load()};
    const auto listener_state = listener_state_.load();
    result.listeners_started = listener_state != ListenerState::inactive && !stop_.stop_requested();
    result.accepting = result.listeners_started && listener_state == ListenerState::accepting;
    result.accept_cooldown = result.listeners_started && listener_state == ListenerState::cooldown;
    result.connection_capacity_available = result.active < std::min(options_.max_connections, options_.users.max_sessions);
    result.accept_pauses = accept_pauses_.load();
    result.transport_security = {tracked_ips_.load(), tracked_ipv6_64_.load(), tracked_ipv6_48_.load(),
        history_rejected_.load(), accept_rate_pauses_.load(), tls_rate_rejected_.load(),
        input_rate_closed_.load(), parser_work_closed_.load()};
    return result;
}

users::PresenceDirectory TcpServer::presence() const {
    std::lock_guard lock(presence_mu_);
    return presence_;
}

bool TcpServer::reload_tls() {
    if (options_.tls_reload_hostname.empty() || !listeners_started() || !std::atomic_load(&tls_context_)) {
        logger_.event_json(JsonCategory::admin, "tls_context_reload", {{"outcome", "unavailable"}});
        return false;
    }
    try {
        auto replacement = std::make_shared<const adcs::Context>(options_.tls_certificate, options_.tls_private_key,
                                                                 options_.tls_reload_hostname, stop_.get_token());
        if (stop_.stop_requested()) { return false; }
        std::atomic_store(&tls_context_, std::move(replacement));
        logger_.info("ADCS TLS context reloaded");
        logger_.event_json(JsonCategory::admin, "tls_context_reload", {{"outcome", "completed"}});
        return true;
    } catch (const std::exception&) {
        logger_.warning("ADCS TLS reload refused; existing context retained");
        logger_.event_json(JsonCategory::admin, "tls_context_reload", {{"outcome", "refused"}});
        return false;
    }
}

void TcpServer::run(const std::function<void()>& ready_callback, const std::function<void()>& draining_callback) {
    if (used_.exchange(true)) { throw std::logic_error("TcpServer::run() may only be called once"); }
    if (stop_.stop_requested()) { return; }

    // Reset active on all exits, including exceptions after partially completed startup.
    struct ResetActive {
        std::atomic<std::size_t>& value;
        std::atomic<std::uint64_t>& closed;
        std::atomic<std::size_t>& online;
        ~ResetActive() {
            // RAII closes all remaining sockets on exceptional exits too.
            closed.fetch_add(value.exchange(0));
            online.store(0);
        }
    } reset{active_, closed_, online_users_};
    Fd epoll;
    std::vector<Fd> listeners;
    Connections connections;
    // On failure close admission before RAII releases any listener or client.
    struct ReactorExit {
        std::atomic<ListenerState>& listeners;
        const std::function<void()>& draining;
        int exceptions{std::uncaught_exceptions()};
        bool begun{};
        void begin() {
            begun = true;
            listeners.store(ListenerState::inactive);
            if (draining) { draining(); }
        }
        ~ReactorExit() {
            if (!begun && std::uncaught_exceptions() > exceptions) {
                try { begin(); } catch (...) { /* Preserve the reactor error. */ }
            }
            listeners.store(ListenerState::inactive);
        }
    } reactor_exit{listener_state_, draining_callback};
    epoll = Fd(::epoll_create1(EPOLL_CLOEXEC));
    if (epoll.get() == -1) { system_failure("epoll_create1"); }
    watch(epoll.get(), wake_fd_, 0, EPOLLIN);
    if (!options_.tls_listeners.empty()) {
        try {
            std::atomic_store(&tls_context_, std::make_shared<const adcs::Context>(
                options_.tls_certificate, options_.tls_private_key, options_.tls_reload_hostname, stop_.get_token()));
        } catch (...) {
            if (stop_.stop_requested()) { return; }
            throw;
        }
    }
    std::vector<bool> secure_listeners;
    std::vector<std::string> addresses;
    auto add_listener = [&](const Endpoint& endpoint, bool secure) {
        if (stop_.stop_requested()) { return; }
        socklen_t size{};
        const auto storage = socket_address(endpoint, size);
        Fd listener(::socket(storage.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
        if (listener.get() == -1) { system_failure("socket"); }
        const int enabled = 1;
        if (::setsockopt(listener.get(), SOL_SOCKET, SO_REUSEADDR, &enabled, sizeof(enabled)) == -1) {
            system_failure("setsockopt SO_REUSEADDR");
        }
        // Separate IPv4/IPv6 listeners; never silently expose an IPv4 wildcard via IPv6.
        if (storage.ss_family == AF_INET6 &&
            ::setsockopt(listener.get(), IPPROTO_IPV6, IPV6_V6ONLY, &enabled, sizeof(enabled)) == -1) {
            system_failure("setsockopt IPV6_V6ONLY");
        }
        if (::bind(listener.get(), reinterpret_cast<const sockaddr*>(&storage), size) == -1) {
            system_failure("bind TCP listener");
        }
        if (::listen(listener.get(), listen_backlog) == -1) { system_failure("listen"); }
        watch(epoll.get(), listener.get(), listeners.size() + 1, EPOLLIN);
        addresses.push_back(bound_address(listener.get()));
        listeners.push_back(std::move(listener));
        secure_listeners.push_back(secure);
    };
    for (const auto& endpoint : options_.listeners) { add_listener(endpoint, false); }
    for (const auto& endpoint : options_.tls_listeners) { add_listener(endpoint, true); }
    if (stop_.stop_requested()) { return; }
    const auto listener_count = listeners.size();
    auto active_settings = options_.current_live_settings ? options_.current_live_settings() : nullptr;
    if (!active_settings) { active_settings = std::make_shared<const LiveSettings>(options_.idle_timeout, options_.chat); }
    adc::LoginLimits login_limits;
    login_limits.anti_flood = options_.chat.flood;
    login_limits.chat = active_settings->chat_policy;
    login_limits.search = options_.search;
    login_limits.transfers = options_.transfers;
    login_limits.welcome_text = active_settings->welcome;
    login_limits.motd_text = active_settings->motd;
    login_limits.connections=options_.max_connections;
    login_limits.users=options_.users;
    login_limits.authentication=options_.authentication;
    login_limits.authentication_limits=options_.authentication_limits;
    auto current_bans=std::atomic_load(&pending_bans_);
    login_limits.roles=options_.roles;login_limits.bans=current_bans;
    login_limits.moderation=options_.moderation;
    auto active_profile = options_.current_hub_profile ? options_.current_hub_profile() : nullptr;
    if (active_profile) { login_limits.hub_profile = *active_profile; }
    auto active_hublist = options_.current_hublist ? options_.current_hublist() : nullptr;
    login_limits.hublist = active_hublist;
    login_limits.hub_commands = options_.hub_commands;
    login_limits.command_bot = true;
    MaxMindLocation maxmind(options_.maxmind_directory);
    login_limits.locate_user = [&maxmind](const std::string& address) { return maxmind.lookup(address); };
    ClientQueue modified, buffered;
    Deadlines deadlines;
    adc::LoginHub login(login_limits, &logger_, [&](users::SessionId id) noexcept {
        if (const auto found = connections.find(id.value()); found != connections.end()) {
            modified.push(found->second.modified);
        }
    });
    auto next_hublist_sample = Clock::time_point{};
    std::uint64_t published_presence{};
    auto publish_users = [&]() noexcept {
        const auto value = login.sessions().statistics();
        online_users_.store(value.online());
        peak_online_users_.store(value.peak_online);
        successful_logins_.store(value.successful_logins);
        sessions_accepted_.store(static_cast<std::uint64_t>(value.sessions.accepted));
        sessions_negotiating_.store(static_cast<std::uint64_t>(value.sessions.negotiating));
        sessions_identified_.store(static_cast<std::uint64_t>(value.sessions.identified));
        sessions_ready_.store(static_cast<std::uint64_t>(value.sessions.ready));
        sessions_closing_.store(static_cast<std::uint64_t>(value.sessions.closing));
        sessions_closed_.store(static_cast<std::uint64_t>(value.sessions.closed));
        sessions_created_.store(value.created_sessions);
        sessions_completed_.store(value.completed_sessions);
        login_samples_.store(value.login_samples);
        login_last_ms_.store(value.login_last_ms);
        login_max_ms_.store(value.login_max_ms);
        const auto search=login.search_statistics();
        for(std::size_t i=0;i<search_statistics_.size();++i){search_statistics_[i].store(search.values[i]);}
        tracked_searches_.store(search.tracked_searches);
        const auto transfers = login.transfer_statistics();
        for(std::size_t i=0;i<transfer_statistics_.size();++i){transfer_statistics_[i].store(transfers.values[i]);}
        const auto mute=login.mute_statistics();
        for(std::size_t i=0;i<mute_statistics_.size();++i){mute_statistics_[i].store(mute.values[i]);}
        const auto kick=login.kick_statistics();
        for(std::size_t i=0;i<kick_statistics_.size();++i){kick_statistics_[i].store(kick.values[i]);}
        const auto chat = login.chat_statistics();
        for (std::size_t i = 0; i < chat_statistics_.size(); ++i) { chat_statistics_[i].store(chat.values[i]); }
        const auto revision = login.sessions().presence_revision();
        if (revision != published_presence) {
            users::PresenceDirectory directory;
            login.sessions().export_presence(directory);
            if (const std::unique_lock lock(presence_mu_, std::try_to_lock); lock.owns_lock()) {
                presence_ = directory;
                published_presence = revision;
            }
        }
    };
    // Publish the final committed model totals before LoginHub destruction,
    // including an exceptional reactor exit. Never expose models to API threads.
    struct PublishOnExit {
        decltype(publish_users)& publish;
        ~PublishOnExit() { publish(); }
    } publish_on_exit{publish_users};
    security::PeerLimiter peer_limiter(options_.security, std::min(options_.max_connections, login.sessions().capacity()));
    security::TokenBucket accept_budget(options_.security.accept_attempts);
    security::TokenBucket tls_start_budget(options_.security.tls_starts);
    security::TokenBucket parser_budget(options_.security.parser_work);
    const auto publish_peer_history = [&] {
        tracked_ips_.store(peer_limiter.tracked_peers());
        tracked_ipv6_64_.store(peer_limiter.tracked_ipv6_64());
        tracked_ipv6_48_.store(peer_limiter.tracked_ipv6_48());
    };
    std::array<std::uint64_t, static_cast<std::size_t>(adcs::IoError::count)> tls_errors{};
    std::uint64_t tls_handshake_rejections{}, tls_unacknowledged_shutdowns{};
    users::SessionIds session_ids(static_cast<std::uint64_t>(listeners.size()+1));
    constexpr int epoll_batch = 64;
    constexpr int tls_batch = 16;
    constexpr int scheduler_batch = 128;
    constexpr int accept_batch = 64;
    std::array<epoll_event, epoll_batch + tls_batch> events{};
    Clock::time_point resume_accepting{};
    bool resource_pause{};
    std::size_t next_listener{};
    std::optional<Clock::time_point> drain_deadline;
    const auto processing = [&] { return drain_deadline ? Clock::now() < *drain_deadline : !stop_.stop_requested(); };

    enum class Warning { invalid_frame, connection_limit, idle, tls_failure, handshake_timeout, peer_io, admission_quota,
        tls_handshake_limit, frame_quota, partial_frame, login_timeout, output_timeout, negotiation_limit, identity_limit,
        authentication_limit, session_id_limit, session_limit, tcp_protection, admission_memory, parser_memory,
        accept_rate, tls_rate, history_full, input_rate, parser_work, count };
    std::array<std::optional<Clock::time_point>, static_cast<std::size_t>(Warning::count)> last_warnings{};
    auto warn_once = [&](Warning category, std::string_view message) {
        const auto now = Clock::now();
        auto& last = last_warnings[static_cast<std::size_t>(category)];
        if (!last || now - *last >= std::chrono::seconds(5)) {
            last = now;
            logger_.warning(message);
        }
    };
    const auto note_tls_error = [&](Connection& connection, const adcs::IoResult& result) {
        connection.tls_error = result.ssl_error;
        connection.openssl_error = result.openssl_error;
        connection.tls_error_kind = result.kind;
        if (result.system_error) { connection.socket_error = result.system_error; }
        if (result.kind != adcs::IoError::none) { ++tls_errors[static_cast<std::size_t>(result.kind)]; }
    };

    auto remove_listener_watch = [&](std::size_t index) {
        if (::epoll_ctl(epoll.get(), EPOLL_CTL_DEL, listeners[index].get(), nullptr) == -1) {
            system_failure("remove TCP listener watch");
        }
    };
    auto pause_listeners = [&](Clock::time_point until) {
        listener_state_.store(ListenerState::cooldown);
        for (std::size_t i = 0; i < listener_count; ++i) { remove_listener_watch(i); }
        resume_accepting = until;
        return accept_pauses_.fetch_add(1) + 1;
    };
    auto pause_accepting = [&](std::string_view reason, int error) {
        resource_pause = true;
        const auto pauses = pause_listeners(Clock::now() + accept_retry_delay);
        logger_.event_json(JsonCategory::hub, "listeners_paused", {
            {"reason", reason}, {"socket_error", static_cast<unsigned>(error)}, {"accept_pauses", pauses},
        });
    };
    auto rearm_listeners = [&] {
        for (std::size_t i = 0; i < listener_count; ++i) {
            const auto error = add_watch(epoll.get(), listeners[i].get(), i + 1, EPOLLIN);
            if (error == 0) { continue; }
            // Only the prefix from this attempt has been added to epoll.
            for (std::size_t added = i; added != 0; --added) { remove_listener_watch(added - 1); }
            if (!watch_resource_error(error)) {
                throw std::system_error(error, std::generic_category(), "rearm TCP listeners");
            }
            resume_accepting = Clock::now() + accept_retry_delay;
            resource_pause = true;
            logger_.event_json(JsonCategory::hub, "listeners_rearm_failed", {{"socket_error", static_cast<unsigned>(error)}});
            return;
        }
        listener_state_.store(ListenerState::accepting);
        if (resource_pause) {
            resource_pause = false;
            logger_.event_json(JsonCategory::hub, "listeners_resumed");
        }
    };
    auto log_peer = [&](std::string_view event, std::uint64_t id, const Connection& connection,
                        std::optional<Cause> transport_cause = {}) noexcept {
        if (!logger_.connection_json_enabled()) { return; }
        try {
            const auto& session = login.session_model(id);
            const auto diagnostic = login.connection_diagnostic(id);
            logging::ConnectionDetails d{};
            d.id = id;
            d.secure = static_cast<bool>(connection.tls);
            d.peer_ip = std::string_view(connection.peer_key).substr(2);
            d.peer_port = connection.peer_port;
            d.local_endpoint = connection.local_endpoint;
            d.sid = diagnostic.sid; d.nickname = diagnostic.nickname; d.role = diagnostic.role;
            d.client = diagnostic.client; d.client_version = diagnostic.client_version;
            d.adc_status = diagnostic.status;
            d.account_id = connection.account_id;
            const auto session_reason = session.terminal_cause();
            if (const auto cause = session_reason ? session_reason : transport_cause) {
                if (*cause == Cause::protocol_rejected) { d.terminal_cause = "protocol_rejected"; }
                else if (*cause == Cause::internal_error) { d.terminal_cause = "internal_error"; }
                else { d.terminal_cause = logging::connection_event_name(session_event(cause)); }
            }
            switch (login.state(id)) {
            case adc::ConnectionState::protocol: d.adc_state = "protocol"; break;
            case adc::ConnectionState::identify: d.adc_state = "identify"; break;
            case adc::ConnectionState::verify: d.adc_state = "verify"; break;
            case adc::ConnectionState::normal: d.adc_state = "normal"; break;
            case adc::ConnectionState::disconnected: d.adc_state = "disconnected"; break;
            }
            d.tls_ready = d.secure && connection.tls_ready;
            d.login_ready = session.was_ready();
            d.tls_close_notify_sent = connection.tls_close_sent_at.has_value();
            d.tls_close_notify_received = connection.tls_close_notify_received;
            if (connection.tls) {
                d.tls_state = connection.tls->handshake_state();
                d.tls_version = connection.tls->negotiated_version();
                d.tls_cipher = connection.tls->negotiated_cipher();
                d.transport_received_bytes = connection.tls->transport_received();
                d.transport_sent_bytes = connection.tls->transport_sent();
                if (transport_cause == Cause::handshake_timeout) {
                    d.tls_timeout_stage = d.transport_received_bytes == 0 ? "no_tls_bytes_read" : "handshake_incomplete";
                }
            } else {
                d.transport_received_bytes = connection.received;
                d.transport_sent_bytes = connection.sent;
            }
            d.tls_handshake_calls = connection.handshake_calls;
            d.tls_error = connection.tls_error; d.tls_reason = connection.openssl_error;
            d.tls_error_kind = adcs::error_name(connection.tls_error_kind);
            d.socket_error = connection.socket_error;
            d.duration_ms = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                Clock::now() - session.timeline().accepted).count());
            d.received_bytes = connection.received; d.sent_bytes = connection.sent;
            d.invalid_frames = connection.invalid_frames;
            d.received_frames = connection.received_frames;
            d.sent_frames = connection.sent_frames;
            d.keepalives = connection.keepalives;
            logger_.connection_json(event, d);
        } catch (...) { /* Best effort; never interfere with disconnect. */ }
    };
    auto disconnect = [&](auto iterator, Event reason) {
        auto& connection = iterator->second;
        if (connection.tls && !connection.tls_ready) {
            adcs_incomplete_.fetch_add(1);
            peer_limiter.release_tls_handshake(connection.peer_key);
        }
        if (connection.tls_close_sent_at && !connection.tls_close_notify_received) {
            ++tls_unacknowledged_shutdowns;
        }
        const auto remaining = connection.decoder.buffered_bytes();
        if (const auto error = connection.decoder.finish()) {
            adc_invalid_.fetch_add(1);
            ++connection.invalid_frames;
            log_adc_input(logger_, "adc_invalid_frame", iterator->first, connection, remaining, adc::parse_error_name(*error));
            warn_once(Warning::invalid_frame, "ADC invalid frame rejected; payload omitted");
        }
        const auto cause = session_cause(reason);
        log_peer(logging::connection_event_name(reason), iterator->first, connection, cause);
        logger_.connection(reason, iterator->first, static_cast<bool>(connection.tls));
        // DEL before close; event tokens are never reused even when the OS reuses an fd.
        ::epoll_ctl(epoll.get(), EPOLL_CTL_DEL, iterator->second.fd.get(), nullptr);
        ClientQueue::erase(connection.modified);
        ClientQueue::erase(connection.buffered);
        deadlines.erase(connection.deadline);
        peer_limiter.release(iterator->second.peer_key, !login.session_model(iterator->first).was_ready());
        login.disconnect(iterator->first, !drain_deadline && reason != Event::shutdown, cause, Clock::now());
        connections.erase(iterator);
        active_.fetch_sub(1);
        closed_.fetch_add(1);
    };
    auto count_security_close = [&](Connection& connection) {
        if (!connection.security_counted) { connection.security_counted=true; security_closed_.fetch_add(1); }
    };
    auto begin_close = [&](auto iterator, adc::CloseReason reason, Clock::time_point now) {
        login.close(iterator->first, reason, now);
    };
    auto client_deadlines = [&](const users::Session& session, const Connection& connection) {
        ClientDeadlines times;
        if (session.closing()) {
            times.terminal = *session.timeline().closing + options_.security.close_timeout;
            if (connection.tls_close_sent_at && drain_deadline) {
                const auto grace_start = std::max(*connection.tls_close_sent_at, *drain_deadline - drain_budget);
                times.terminal = std::min(times.terminal, grace_start + shutdown_alert_grace);
            }
            return times;
        }
        const auto accepted = session.timeline().accepted;
        if (connection.tcp_eof) { times.terminal = *connection.tcp_eof + options_.security.close_timeout; }
        if (connection.tls && !connection.tls_ready) { times.handshake = accepted + options_.security.tls_handshake_timeout; }
        times.partial = connection.frame_deadline.next();
        if (!session.was_ready()) { times.login = accepted + options_.security.login_timeout; }
        if (connection.output_progress) { times.output = *connection.output_progress + options_.security.output_timeout; }
        const auto idle = active_settings->idle_timeout.count() == 0 && !session.was_ready()
            ? default_idle_timeout : active_settings->idle_timeout;
        if (idle.count() != 0) { times.idle = connection.last_activity + idle; }
        return times;
    };
    auto expire = [&](auto iterator, Clock::time_point now) {
        auto& connection = iterator->second;
        const auto times = client_deadlines(login.session_model(iterator->first), connection);
        if (now >= times.terminal) {
            // The terminal ADC output and local alert were already delivered.
            // Retain the session's terminal event when only the peer alert is missing.
            const auto reason = connection.tls_close_sent_at
                ? session_event(login.session_model(iterator->first).terminal_cause()) : Event::close_timeout;
            disconnect(iterator, reason);
            return true;
        }
        const bool handshake = connection.tls && !connection.tls_ready;
        const bool handshake_expired = now >= times.handshake;
        const bool partial_expired = now >= times.partial;
        const bool idle_expired = now >= times.idle;
        const bool login_expired = now >= times.login;
        const bool output_expired = now >= times.output;
        if (!handshake_expired && !partial_expired && !idle_expired && !login_expired && !output_expired) { return false; }
        if (handshake_expired || (handshake && (idle_expired || login_expired))) {
            count_security_close(connection);
            warn_once(Warning::handshake_timeout, "ADCS handshake timed out; connection closed");
            disconnect(iterator, Event::handshake_timeout);
        } else if (partial_expired) {
            count_security_close(connection);
            warn_once(Warning::partial_frame, "Security partial frame timed out; connection closed");
            begin_close(iterator, adc::CloseReason::partial_frame_timeout, now);
            return false;
        } else if (login_expired || output_expired) {
            count_security_close(connection);
            warn_once(login_expired ? Warning::login_timeout : Warning::output_timeout,
                      login_expired ? "ADC login timed out; connection closed" : "ADC output stalled; connection closed");
            if (output_expired) { disconnect(iterator, Event::output_timeout); }
            else {
                begin_close(iterator, adc::CloseReason::login_timeout, now);
                return false;
            }
        } else {
            warn_once(Warning::idle, "Network idle connection closed");
            begin_close(iterator, adc::CloseReason::idle_timeout, now);
            return false;
        }
        return true;
    };
    auto finish_terminal_close = [&](auto iterator, std::optional<std::uint32_t> readiness) {
        const auto id = iterator->first;
        auto& connection = iterator->second;
        const auto& session = login.session_model(id);
        const auto reason = session_event(session.terminal_cause());
        if (reason == Event::output_limit) { count_security_close(connection); }
        if (session.immediate() || !connection.tls || !connection.tls_ready || connection.socket_failed ||
            (connection.hung_up && !connection.tls_close_sent_at)) {
            disconnect(iterator, reason);
            return true;
        }
        if (connection.write_wait || connection.input_wants_write) { return false; }
        if (expire(iterator, Clock::now())) { return true; }
        const auto ready_for = [&](adcs::IoStatus wait) {
            return readiness && ClientInterest::ready(*readiness, wait == adcs::IoStatus::want_write);
        };
        if (!connection.tls_close_sent_at) {
            if (connection.tls_close_wait && !ready_for(*connection.tls_close_wait)) { return false; }
            const auto result = connection.tls->send_close_notify();
            if (result.status == adcs::IoStatus::want_read || result.status == adcs::IoStatus::want_write) {
                connection.tls_close_wait = result.status;
                return false;
            }
            if (result.status != adcs::IoStatus::error) { connection.tls_close_sent_at = Clock::now(); }
            if (result.status != adcs::IoStatus::complete) {
                if (result.status == adcs::IoStatus::closed) { connection.tls_close_notify_received = true; }
                else { note_tls_error(connection, result); }
                disconnect(iterator, reason);
                return true;
            }
            connection.tls_close_wait = adcs::IoStatus::want_read;
        }
        // Drain TLS control messages and any input sent before the peer alert.
        // The application session is already terminal, so that input is discarded.
        const auto wait = *connection.tls_close_wait;
        if (!readiness) { return false; }
        if (ready_for(wait) || (wait == adcs::IoStatus::want_read && connection.tls->pending())) {
            for (int batch = 0; batch < read_budget && processing(); ++batch) {
                if (expire(iterator, Clock::now())) { return true; }
                const auto result = connection.tls->receive(connection.input.data(), connection.input.size());
                if (result.status == adcs::IoStatus::complete) {
                    connection.tls_close_wait = adcs::IoStatus::want_read;
                    connection.received += result.bytes;
                    received_bytes_.fetch_add(result.bytes);
                    continue;
                }
                if (result.status == adcs::IoStatus::want_read || result.status == adcs::IoStatus::want_write) {
                    if (!connection.hung_up) {
                        connection.tls_close_wait = result.status;
                        return false;
                    }
                } else if (result.status == adcs::IoStatus::closed) {
                    connection.tls_close_notify_received = true;
                } else {
                    note_tls_error(connection, result);
                }
                disconnect(iterator, reason);
                return true;
            }
            return false;
        }
        if (connection.hung_up) {
            disconnect(iterator, reason);
            return true;
        }
        return false;
    };
    auto refresh_client = [&](Connections::iterator entry, Clock::time_point now) {
        if (expire(entry, now)) { return; }
        const auto token = entry->first;
        auto& connection = entry->second;
        const bool pending = !login.output(token).empty();
        const bool closing = login.closing(token);
        if (login.must_close(token) && finish_terminal_close(entry, std::nullopt)) { return; }
        if (connection.tcp_eof && !pending && !closing) {
            disconnect(entry, Event::peer_closed);
            return;
        }
        if (pending && !connection.output_progress) { connection.output_progress = now; }
        if (!pending) { connection.output_progress.reset(); }
        bool read = !connection.input_wants_write && !closing && !connection.tcp_eof;
        bool write = connection.input_wants_write || (connection.tls_ready && pending);
        const auto wait = connection.tls_close_wait ? connection.tls_close_wait : connection.write_wait;
        if (wait) {
            read = *wait == adcs::IoStatus::want_read;
            write = *wait == adcs::IoStatus::want_write;
        }
        const auto interest = connection.readiness.mask(read, write);
        if (interest != connection.interest) {
            update_client_interest(epoll.get(), connection.fd.get(), token, interest);
            connection.interest = interest;
        }
        const bool can_read_buffered = (!closing && !wait) || connection.tls_close_sent_at.has_value();
        if (read && can_read_buffered && connection.tls && connection.tls_ready && connection.tls->pending()) {
            buffered.push(connection.buffered);
        } else {
            ClientQueue::erase(connection.buffered);
        }
        const auto next = client_deadlines(login.session_model(token), connection).next();
        if (next != connection.deadline->first) {
            auto node = deadlines.extract(connection.deadline);
            node.key() = next;
            connection.deadline = deadlines.insert(std::move(node));
        }
    };
    std::optional<Clock::time_point> busy_from;
    auto note_reactor = [&](std::uint64_t milliseconds) noexcept {
        reactor_last_ms_.store(milliseconds);
        if (milliseconds > reactor_max_ms_.load()) { reactor_max_ms_.store(milliseconds); }
        const auto samples = reactor_samples_.load();
        if (samples != std::numeric_limits<std::uint64_t>::max()) { reactor_samples_.store(samples + 1); }
    };
    // All listener and session/transport initialization is complete.
    if (!stop_.stop_requested()) {
        listener_state_.store(ListenerState::accepting);
        if (ready_callback) { ready_callback(); }
        for (std::size_t i = 0; i < addresses.size(); ++i) {
            const bool secure = secure_listeners[i];
            logger_.info(std::string(secure ? "ADCS" : "Network") + " listening on " + addresses[i]);
            logger_.event_json(JsonCategory::hub, "listener_ready", {
                {"local_endpoint", addresses[i]}, {"transport", secure ? "ADCS" : "ADC"},
            });
        }
        logger_.event_json(JsonCategory::hub, "hub_ready");
    }
    const auto update_running_hub = [&] {
        if (options_.current_live_settings) {
            auto settings = options_.current_live_settings();
            if (settings && settings != active_settings) {
                if (settings->idle_timeout != active_settings->idle_timeout) {
                    // This is a configuration change, not part of the steady-state loop.
                    for (auto& [id, connection] : connections) { modified.push(connection.modified); }
                }
                login.update_chat(settings->chat_policy, settings->welcome, settings->motd);
                active_settings = std::move(settings);
            }
        }
        login.poll_moderation();
        std::shared_ptr<KickJob> job;
        {
            std::lock_guard lock(kick_mu_);
            job=std::move(kick_job_);
        }
        if(job){
            std::lock_guard lock(job->mutex);
            if(!job->cancelled){
                job->result=login.kick_verified(job->actor,job->target,job->reason);
                job->done.notify_one();
            }
        }
        if(auto policy=std::atomic_load(&pending_bans_);policy!=current_bans){
            const auto closed=static_cast<std::uint64_t>(login.replace_bans(policy));
            current_bans=std::move(policy);
            if(ban_applied_.load()!=std::numeric_limits<std::uint64_t>::max()){ban_applied_.fetch_add(1);}
            const auto before=ban_closed_.load();
            ban_closed_.store(before+std::min(closed,std::numeric_limits<std::uint64_t>::max()-before));
            if (closed != 0) { logger_.event_json(JsonCategory::admin, "ban_policy_enforced", {{"connections_closed", closed}}); }
        }
        if (listener_state_.load() == ListenerState::cooldown && Clock::now() >= resume_accepting) { rearm_listeners(); }
    };
    auto admit_client = [&](Fd& client, const sockaddr_storage& remote, bool secure) {
        const auto reject = [&](std::string_view reason, int error = 0) noexcept {
            rejected_.fetch_add(1);
            if (!logger_.connection_json_enabled()) { return; }
            try {
                const auto key = peer_identity(remote);
                const auto endpoint = bound_address(client.get());
                logging::ConnectionDetails d{};
                d.secure = secure; d.peer_ip = std::string_view(key).substr(2);
                d.socket_error = error;
                d.peer_port = peer_port(remote); d.local_endpoint = endpoint;
                logger_.connection_json(reason, d);
            } catch (...) { /* Best effort. */ }
        };
        if (connections.size() >= options_.max_connections) {
            reject("connection_limit");
            warn_once(Warning::connection_limit, "Network connection limit reached; excess peer rejected");
            return;
        }
        if (login.sessions().size() >= login.sessions().capacity()) {
            reject("session_limit");
            warn_once(Warning::session_limit, "User session limit reached; excess peer rejected");
            return;
        }
        try {
            const auto admitted_at = Clock::now();
            const auto key = peer_identity(remote);
            const auto address = std::string_view(key).substr(2);
            if (current_bans && current_bans->ip(address, bans::Directory::now())) {
                reject("ip_banned");
                security_rejected_.fetch_add(1);
                return;
            }
            using Admission = security::PeerLimiter::Admission;
            if (secure && !tls_start_budget.available(admitted_at)) {
                tls_rate_rejected_.fetch_add(1);
                security_rejected_.fetch_add(1);
                reject("tls_start_rate");
                warn_once(Warning::tls_rate, "ADCS handshake start rate reached; peer rejected");
                return;
            }
            const auto admitted = peer_limiter.admit(key, admitted_at, secure, peer_ipv6_prefix(remote));
            if (admitted != Admission::accepted) {
                security_rejected_.fetch_add(1);
                if (admitted == Admission::tls_handshake_limit) {
                    ++tls_handshake_rejections;
                    reject("tls_handshake_limit");
                    warn_once(Warning::tls_handshake_limit, "ADCS pending handshake limit reached; peer rejected");
                } else if (admitted == Admission::history_full) {
                    history_rejected_.fetch_add(1);
                    reject("admission_history_full");
                    warn_once(Warning::history_full, "Security admission history is full; peer rejected");
                } else {
                    reject("admission_quota");
                    warn_once(Warning::admission_quota, "Security admission or pending-login quota reached; peer rejected");
                }
                return;
            }
            ClientAdmission admission{peer_limiter, key, epoll.get(), client.get(), connections, deadlines, secure, {}};
            const auto allocated = session_ids.acquire();
            if (!allocated) {
                reject("session_id_limit");
                warn_once(Warning::session_id_limit, "Session identifier space exhausted; peer rejected");
                return;
            }
            const auto token = allocated->value();
            if (!protect_tcp_socket(client.get(), tcp_user_timeout)) {
                reject("tcp_protection_failed", errno);
                warn_once(Warning::tcp_protection, "TCP socket protection failed; peer rejected");
                return;
            }
            std::unique_ptr<adcs::Connection> tls;
            if (secure) {
                (void)tls_start_budget.admit(admitted_at);
                try {
                    const auto context = std::atomic_load(&tls_context_);
                    tls = std::make_unique<adcs::Connection>(*context, client.get());
                } catch (const std::bad_alloc&) {
                    throw;
                } catch (const std::exception&) {
                    reject("tls_initialization_failed");
                    warn_once(Warning::tls_failure, "ADCS session initialization failed; peer rejected");
                    return;
                }
            }
            if (const auto error = add_watch(epoll.get(), client.get(), token, ClientInterest::input)) {
                if (!watch_resource_error(error)) { throw std::system_error(error, std::generic_category(), "epoll_ctl ADD"); }
                reject("epoll_resource_limit", error);
                logger_.error("TCP epoll watch resource limit; retrying in one second");
                pause_accepting("epoll_resource_limit", error);
                return;
            }
            admission.watched = true;
            const auto [entry, inserted] = connections.try_emplace(token, token, admitted_at, key, std::move(tls), options_.security);
            if (!inserted) { throw std::logic_error("Duplicate transport connection ID"); }
            admission.transport = entry;
            auto& connection = entry->second;
            connection.deadline = deadlines.emplace(no_deadline, token);
            admission.indexed = true;
            login.connect(token, address, secure ? users::Transport::adcs : users::Transport::adc, admitted_at);

            connection.fd = std::move(client);
            admission.committed = true;
            modified.push(connection.modified);
            const auto active = active_.fetch_add(1) + 1;
            peak_connections_.store(std::max(peak_connections_.load(), active));
            accepted_.fetch_add(1);
            logger_.connection(Event::accepted, token, secure);
            if (logger_.connection_json_enabled()) {
                connection.peer_port = peer_port(remote);
                try { connection.local_endpoint = bound_address(connection.fd.get()); } catch (...) {}
                log_peer("accepted", token, connection);
            }
        } catch (const std::bad_alloc&) {
            reject("admission_allocation", ENOMEM);
            warn_once(Warning::admission_memory, "TCP admission allocation failed; retrying in one second");
            pause_accepting("admission_allocation", ENOMEM);
        }
    };
    while (true) {
        if (!drain_deadline) {
            if (!stop_.stop_requested() && login.poll_hub_commands()) { restart_requested_ = true; }
            if (stop_.stop_requested() || restart_requested_) {
                reactor_exit.begin();
                listeners.clear();
                std::shared_ptr<KickJob> kick;
                {
                    const std::lock_guard lock(kick_mu_);
                    kick = std::move(kick_job_);
                }
                if (kick) {
                    const std::lock_guard lock(kick->mutex);
                    kick->cancelled = true;
                    kick->done.notify_one();
                }
                const auto now = Clock::now();
                drain_deadline = now + drain_budget;
                for (auto it = connections.begin(); it != connections.end(); ++it) {
                    begin_close(it, adc::CloseReason::shutdown, now);
                    modified.push(it->second.modified);
                }
            } else {
                update_running_hub();
            }
        }
        if (drain_deadline && (!processing() || connections.empty())) { break; }
        // Both normal work and a batch of expired clients get a turn. Leftover
        // work makes the next epoll wait nonblocking, so listeners and stop run too.
        for (int batch = 0; batch < scheduler_batch && processing(); ++batch) {
            const auto token = modified.pop();
            if (!token) { break; }
            refresh_client(connections.find(*token), Clock::now());
        }
        for (int batch = 0; batch < scheduler_batch && !deadlines.empty() && processing(); ++batch) {
            const auto now = Clock::now();
            const auto first = deadlines.begin();
            if (first->first > now) { break; }
            const auto found = connections.find(first->second);
            ClientQueue::erase(found->second.modified);
            refresh_client(found, now);
        }
        if (drain_deadline && (!processing() || connections.empty())) { break; }
        peer_limiter.expire_history(Clock::now());
        publish_peer_history();
        publish_users();
        if (busy_from) {
            const auto elapsed = Clock::now() - *busy_from;
            if (elapsed >= Clock::duration::zero()) {
                const auto milliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count();
                note_reactor(milliseconds > 0 ? static_cast<std::uint64_t>(milliseconds) : 0);
            }
            busy_from.reset();
        }
        // The 250 ms ceiling also serves owner-thread polls for other subsystems.
        int timeout = buffered.empty() && modified.empty() ? 250 : 0;
        const auto wait_started_at = Clock::now();
        const auto limit_wait = [&](Clock::time_point deadline) {
            if (deadline == no_deadline) { return; }
            const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(deadline - wait_started_at).count();
            timeout = static_cast<int>(std::clamp<decltype(remaining)>(remaining, 0, timeout));
        };
        if (!deadlines.empty()) { limit_wait(deadlines.begin()->first); }
        if (drain_deadline) { limit_wait(*drain_deadline); }
        else if (listener_state_.load() == ListenerState::cooldown) { limit_wait(resume_accepting); }
        const int count = ::epoll_wait(epoll.get(), events.data(), epoll_batch, timeout);
        if (count == -1) {
            if (errno == EINTR) { continue; }
            system_failure("epoll_wait");
        }
        busy_from = Clock::now();
        // An API write can complete while epoll waits. Read the current profile
        // before handling the next client command or connection.
        if (!drain_deadline && !processing()) { continue; }
        if (!drain_deadline && options_.current_hub_profile) {
            auto profile = options_.current_hub_profile();
            if (profile && profile != active_profile) {
                login.update_hub_profile(*profile);
                active_profile = std::move(profile);
            }
        }
        if (!drain_deadline) { login.poll_command_bot(); }
        if (!drain_deadline && options_.current_hublist) {
            auto settings = options_.current_hublist();
            if (settings != active_hublist) {
                active_hublist = std::move(settings);
                login.update_hublist(active_hublist);
                next_hublist_sample = {};
            }
            if (active_hublist && active_hublist->registers() && *busy_from >= next_hublist_sample) {
                const auto snapshot = login.hublist_statistics(*busy_from);
                const std::lock_guard lock(hublist_mu_);
                hublist_statistics_ = snapshot;
                sampled_hublist_ = active_hublist;
                next_hublist_sample = *busy_from + std::chrono::seconds(1);
            }
        }
        // OpenSSL may already hold decrypted data without kernel readiness.
        // Give that work its own bounded batch and coalesce redundant wakes.
        int ready_count = count;
        for (int batch = 0; batch < tls_batch; ++batch) {
            const auto pending = buffered.pop();
            if (!pending) { break; }
            const auto epoll_end = events.begin() + count;
            const auto match = std::find_if(events.begin(), epoll_end, [&](const auto& event) {
                return event.data.u64 == *pending;
            });
            if (match != epoll_end) { continue; }
            auto& ready = events[static_cast<std::size_t>(ready_count++)];
            // Buffered plaintext only drives SSL_read, never a socket retry.
            ready.events = 0;
            ready.data.u64 = *pending;
        }
        std::array<std::uint32_t, max_listeners> listener_events{};
        for (int event_index = 0; event_index < ready_count; ++event_index) {
            const auto event = events[static_cast<std::size_t>(event_index)];
            if (!processing()) { break; }
            const auto token = event.data.u64;
            if (token == 0) {
                std::uint64_t wakeups{};
                if (::read(wake_fd_, &wakeups, sizeof(wakeups)) < 0 && errno != EAGAIN && errno != EINTR) {
                    system_failure("read stop eventfd");
                }
                continue;
            }
            if (token <= listener_count) {
                listener_events[static_cast<std::size_t>(token - 1)] = event.events;
                continue;
            }
            const auto found = connections.find(token);
            if (found == connections.end()) { continue; } // stale event from a closed connection
            found->second.readiness.observe(event.events);
            found->second.hung_up |= (event.events & EPOLLHUP) != 0;
            found->second.socket_failed |= (event.events & EPOLLERR) != 0;
            // Check absolute deadlines before allowing newly readable bytes to
            // complete a frame or restart an idle timer.
            if (expire(found, Clock::now())) { continue; }
            const bool trace = logger_.connection_json_enabled();
            std::size_t frame_input_bytes{};
            const auto record_frame = [&](const adc::ParseResult& result) {
                auto& connection = found->second;
                if (const auto* message = std::get_if<adc::Message>(&result)) {
                    adc_frames_.fetch_add(1);
                    ++connection.received_frames;
                    if (message->kind == adc::Command::unknown) { adc_unknown_.fetch_add(1); }
                    if (login.needs_identity_check(token,*message) && !peer_limiter.identity_check(connection.peer_key,Clock::now())) {
                        connection.security_violation = connection.identity_violation = true;
                        log_adc_input(logger_, "adc_frame_dropped", token, connection, frame_input_bytes, "identity_limit");
                        return; // No INF validation/Tiger work on a denied attempt.
                    }
                    const auto before_chat = login.chat_statistics();
                    const bool was_closing = login.closing(token);
                    login.receive(token, *message, chat::FloodClock::now(), frame_input_bytes);
                    if (!was_closing && login.closing(token)) { log_peer("closing", token, connection); }
                    if (!was_closing && login.session_model(token).terminal_cause() == Cause::authentication_limit) {
                        security_closed_.fetch_add(1);
                        warn_once(Warning::authentication_limit,"Authentication attempt limit reached; connection closed");
                    }
                    const auto after_chat = login.chat_statistics();
                    for (std::size_t i = 0; i < chat::event_names.size(); ++i) {
                        if (before_chat.values[i+1] != after_chat.values[i+1]) {
                            logger_.chat_event(static_cast<chat::Event>(i));
                        }
                    }
                } else if (std::holds_alternative<adc::KeepAlive>(result)) {
                    adc_keepalives_.fetch_add(1);
                    ++connection.keepalives;
                    log_adc_input(logger_, "adc_keepalive", token, connection, frame_input_bytes);
                } else {
                    adc_invalid_.fetch_add(1);
                    ++connection.invalid_frames;
                    log_adc_input(logger_, "adc_invalid_frame", token, connection, frame_input_bytes,
                                  adc::parse_error_name(std::get<adc::ParseError>(result)));
                    warn_once(Warning::invalid_frame, "ADC invalid frame rejected; payload omitted");
                    if (connection.invalid_frames >= options_.security.max_invalid_frames) {
                        connection.security_violation = true;
                    }
                }
            };
            bool removed = false;
            bool closed = false;
            const bool socket_failed = found->second.socket_failed;
            const bool transport_ending = found->second.hung_up || socket_failed;
            auto close_reason = Event::peer_closed;
            const auto close_on_tls_notify = [&] {
                found->second.input_wants_write = false;
                found->second.tls_close_notify_received = true;
                begin_close(found, adc::CloseReason::tls_closed, Clock::now());
            };
            if (found->second.tls && !found->second.tls_ready &&
                ClientInterest::ready(event.events, found->second.input_wants_write)) {
                auto& connection = found->second;
                if (!socket_failed && (event.events & (EPOLLRDHUP | EPOLLHUP)) != 0 &&
                    connection.tls->transport_received() == 0) {
                    // A TCP-only probe can disconnect without ever starting TLS.
                    // Let OpenSSL handle any bytes still queued before the FIN.
                    char byte;
                    if (::recv(connection.fd.get(), &byte, sizeof(byte), MSG_PEEK) == 0) {
                        disconnect(found, Event::peer_closed);
                        continue;
                    }
                }
                ++connection.handshake_calls;
                const auto result = connection.tls->handshake();
                if (result.status == adcs::IoStatus::error) { note_tls_error(connection, result); }
                const auto completed_at = Clock::now();
                if (expire(found, completed_at)) { continue; }
                if (result.status == adcs::IoStatus::complete) {
                    connection.tls_ready = true;
                    peer_limiter.release_tls_handshake(connection.peer_key);
                    login.transport_ready(token, completed_at, connection.tls->negotiated_version());
                    connection.last_activity = completed_at;
                    adcs_handshakes_.fetch_add(1);
                    logger_.connection(Event::tls_ready, token, true);
                    log_peer("tls_ready", token, connection);
                    connection.input_wants_write = false;
                } else if (result.status == adcs::IoStatus::want_write || result.status == adcs::IoStatus::want_read) {
                    connection.input_wants_write = result.status == adcs::IoStatus::want_write;
                } else {
                    closed = true;
                    close_reason = Event::tls_handshake_failed;
                    warn_once(Warning::tls_failure, "ADCS handshake failed; connection closed");
                }
            }
            // Retry a pinned SSL write before any SSL_read. Queue storage and
            // the byte range stay unchanged across WANT_READ/WANT_WRITE.
            auto flush_output = [&](int budget = 8) {
                auto& connection = found->second;
                if (!connection.tls_ready || connection.input_wants_write) { return; }
                const auto& session = login.session_model(token);
                for (int batch = 0; batch < budget && processing(); ++batch) {
                    if (connection.tls &&
                        !ClientInterest::ready(event.events, connection.write_wait != adcs::IoStatus::want_read)) { break; }
                    const auto output = login.output(token);
                    if (output.empty() || session.immediate()) { break; }
                    std::size_t sent = 0;
                    if (connection.tls) {
                        const auto result = connection.tls->send(output.data(), output.size());
                        if (result.status == adcs::IoStatus::want_read || result.status == adcs::IoStatus::want_write) {
                            connection.write_wait = result.status;
                            break;
                        }
                        connection.write_wait.reset();
                        if (result.status != adcs::IoStatus::complete) {
                            if (result.status == adcs::IoStatus::closed) { close_on_tls_notify(); }
                            else {
                                note_tls_error(connection, result);
                                closed = true; close_reason = Event::write_error;
                            }
                            break;
                        }
                        sent = result.bytes;
                    } else {
                        const auto result = ::send(connection.fd.get(), output.data(), output.size(), MSG_NOSIGNAL);
                        if (result > 0) { sent = static_cast<std::size_t>(result); }
                        else if (result < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) { break; }
                        else if (result < 0 && errno == EINTR) { continue; }
                        else {
                            connection.socket_error = result < 0 ? errno : 0;
                            closed = true; close_reason = Event::write_error; break;
                        }
                    }
                    if (sent == 0) { closed = true; close_reason = Event::write_error; break; }
                    sent_bytes_.fetch_add(static_cast<std::uint64_t>(sent));
                    connection.sent += sent;
                    if (sent == output.size()) { ++connection.sent_frames; }
                    const bool became_ready = login.consume(token, sent);
                    connection.output_progress = Clock::now();
                    // A client receiving traffic may suppress its keepalives.
                    if (session.ready()) { connection.last_activity = *connection.output_progress; }
                    if (became_ready) {
                        peer_limiter.complete_login(connection.peer_key);
                        logger_.connection(Event::login_ready, token, static_cast<bool>(connection.tls));
                        if (trace) {
                            // Retain the diagnostic ID after the session revokes its grants on close.
                            connection.account_id = login.authenticated_account(token).value_or(0);
                            log_peer("login_ready", token, connection);
                        }
                    }
                }
                if (login.output(token).empty()) { connection.output_progress.reset(); }
            };
            // Drain readable data that arrived with a hangup or socket error.
            // On hangup, a pinned write still needs its requested readiness.
            if (!closed && !socket_failed && found->second.tls_ready && !found->second.input_wants_write) {
                if (!transport_ending) { flush_output(); }
                else if (found->second.write_wait == adcs::IoStatus::want_write) { flush_output(1); }
            }
            const bool readable = ClientInterest::ready(event.events, found->second.input_wants_write) ||
                (!found->second.input_wants_write && found->second.tls && found->second.tls->pending());
            // OpenSSL permits a read after a write that wanted read readiness.
            // Drain input without starting another write on a closing transport.
            const bool write_blocks_read = found->second.write_wait &&
                !(transport_ending && found->second.write_wait == adcs::IoStatus::want_read);
            bool read_budget_exhausted = false;
            auto quota_warning = std::pair{Warning::frame_quota,
                std::string_view("Security frame quota reached; connection closed")};
            if (!closed && found->second.tls_ready && !write_blocks_read &&
                (!login.closing(token) || found->second.input_wants_write) && !found->second.tcp_eof && readable) {
                for (int batch = 0; batch < read_budget && processing(); ++batch) {
                    if (expire(found, Clock::now())) { removed = true; break; }
                    if (login.closing(token) && !found->second.input_wants_write) { break; }
                    std::size_t size = 0;
                    if (found->second.tls) {
                        const auto result = found->second.tls->receive(found->second.input.data(), found->second.input.size());
                        if (result.status == adcs::IoStatus::complete) {
                            size = result.bytes;
                            found->second.input_wants_write = false;
                        } else if (result.status == adcs::IoStatus::want_read ||
                                   result.status == adcs::IoStatus::want_write) {
                            found->second.input_wants_write = result.status == adcs::IoStatus::want_write;
                            break;
                        } else {
                            if (result.status == adcs::IoStatus::closed) {
                                close_on_tls_notify();
                            } else {
                                note_tls_error(found->second, result);
                                closed = true;
                                close_reason = Event::tls_read_error;
                                warn_once(Warning::peer_io, "Network peer I/O failed; connection closed");
                            }
                            break;
                        }
                    } else {
                        const auto received = ::recv(found->second.fd.get(), found->second.input.data(), found->second.input.size(), 0);
                        if (received > 0) {
                            size = static_cast<std::size_t>(received);
                        } else if (received == 0) {
                            // All input before FIN has been read. The send half
                            // can still deliver replies within the close budget.
                            found->second.readiness.end_input();
                            found->second.tcp_eof = Clock::now();
                            break;
                        } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                            break;
                        } else if (errno != EINTR) {
                            closed = true;
                            found->second.socket_error = errno;
                            close_reason = Event::tcp_read_error;
                            warn_once(Warning::peer_io, "Network peer I/O failed; connection closed");
                            break;
                        } else {
                            continue;
                        }
                    }
                    if (size == 0) { break; }
                    const auto read_at = Clock::now();
                    auto& connection = found->second;
                    connection.received += size;
                    received_bytes_.fetch_add(static_cast<std::uint64_t>(size));
                    if (expire(found, read_at)) { removed = true; break; }
                    if (login.closing(token)) {
                        // Finish an existing SSL_read WANT_WRITE dependency,
                        // then discard plaintext and resume terminal output.
                        break;
                    }
                    connection.last_activity = read_at;
                    const bool connection_credit = connection.byte_budget.admit(read_at, size);
                    if (!connection_credit || !peer_limiter.admit_bytes(connection.peer_key, size, read_at)) {
                        connection.security_violation = true;
                        input_rate_closed_.fetch_add(1);
                        quota_warning = {Warning::input_rate, "Security input byte rate reached; connection closed"};
                        log_adc_input(logger_, "adc_input_dropped", token, connection, size,
                                      connection_credit ? "ip_input_byte_rate" : "connection_input_byte_rate");
                        (void)connection.decoder.finish();
                    }
                    // At most one decoder result per segment. Stop immediately
                    // after a quota breach rather than parsing the remainder.
                    auto input = std::string_view(connection.input.data(), size);
                    const auto& session = login.session_model(token);
                    const auto session_deadline = [&] {
                        auto times = client_deadlines(session, connection);
                        times.partial = no_deadline;
                        return times.next();
                    };
                    auto other_deadline = session_deadline();
                    while (!input.empty() && !connection.security_violation) {
                        const auto now = Clock::now();
                        connection.frame_deadline.observe(read_at, options_.security.partial_frame_timeout);
                        const auto deadline = std::min(other_deadline, connection.frame_deadline.next());
                        if (now >= deadline) {
                            removed = expire(found, now);
                            break;
                        }
                        const auto lf = input.find('\n');
                        const bool terminated = lf != std::string_view::npos;
                        const auto body = input.substr(0, lf);
                        const auto length = body.size() + (terminated ? 1U : 0U);
                        const bool negotiating = !session.closing() && !session.was_ready();
                        if (negotiating && !connection.negotiation.admit_bytes(length)) {
                            connection.security_violation = connection.negotiation_violation = true;
                            log_adc_input(logger_, "adc_frame_dropped", token, connection, length, "negotiation_byte_limit");
                            break; // Includes unfinished/discarded bytes, before decoder allocation/work.
                        }
                        const auto body_bytes = connection.decoder.buffered_bytes() + body.size();
                        frame_input_bytes = body_bytes + (terminated ? 1U : 0U);
                        const bool oversized = body_bytes > adc::max_frame_bytes;
                        const bool produces_result = !connection.decoder.discarding() && (terminated || oversized);
                        if (produces_result) {
                            const bool over_rate = !connection.frame_budget.admit(now);
                            const bool over_negotiation = !over_rate && negotiating && !connection.negotiation.admit_frame();
                            if (over_rate || over_negotiation) {
                                connection.security_violation = true;
                                connection.negotiation_violation = over_negotiation;
                                log_adc_input(logger_, "adc_frame_dropped", token, connection, frame_input_bytes,
                                              over_rate ? "frame_quota" : "negotiation_frame_limit");
                                (void)connection.decoder.finish(); // This frame has already been accounted for.
                                break;
                            }
                            const auto work = security::parser_work_units(
                                oversized ? 0U : static_cast<std::uint32_t>(body_bytes));
                            if (!parser_budget.admit(now, work)) {
                                connection.security_violation = true;
                                parser_work_closed_.fetch_add(1);
                                quota_warning = {Warning::parser_work, "Security parser work budget reached; connection closed"};
                                log_adc_input(logger_, "adc_frame_dropped", token, connection, frame_input_bytes, "parser_work_budget");
                                (void)connection.decoder.finish();
                                break;
                            }
                        }
                        std::optional<adc::ParseResult> result;
                        try {
                            result = connection.decoder.feed_part(body, terminated);
                        } catch (const std::bad_alloc&) {
                            // Parsing has not dispatched a message into the session model.
                            (void)connection.decoder.finish();
                            warn_once(Warning::parser_memory, "ADC parser allocation failed; connection closed");
                            disconnect(found, Event::adc_parser_allocation);
                            removed = true;
                            break;
                        }
                        const auto decoded_at = Clock::now();
                        connection.frame_deadline.decoded(now, decoded_at, connection.decoder.in_progress(),
                                                          connection.decoder.discarding(), options_.security.discard_timeout);
                        // Preserve parse accounting for coalesced input after a
                        // protocol close. A deadline still gates every result.
                        if (decoded_at >= std::min(deadline, connection.frame_deadline.next())) {
                            removed = expire(found, decoded_at);
                            break;
                        }
                        if (result) {
                            record_frame(*result);
                            // Dispatch can change login or output state.
                            if (std::holds_alternative<adc::Message>(*result)) { other_deadline = session_deadline(); }
                        }
                        input.remove_prefix(length);
                    }
                    if (removed) { break; }
                    if (found->second.security_violation) {
                        count_security_close(found->second);
                        if (found->second.negotiation_violation) {
                            warn_once(Warning::negotiation_limit, "Security negotiation limit reached; connection closed");
                            begin_close(found, adc::CloseReason::negotiation_limit, Clock::now());
                        } else if (found->second.identity_violation) {
                            warn_once(Warning::identity_limit, "Security identity verification limit reached; connection closed");
                            begin_close(found, adc::CloseReason::identity_limit, Clock::now());
                        } else {
                            warn_once(quota_warning.first, quota_warning.second);
                            begin_close(found, adc::CloseReason::security_quota, Clock::now());
                        }
                        break;
                    }
                    if (login.closing(token)) { break; }
                    read_budget_exhausted = batch + 1 == read_budget;
                }
            }
            if (removed) { continue; }
            if (!transport_ending && !closed && !found->second.write_wait) { flush_output(); }
            const bool drain_input = transport_ending && read_budget_exhausted && !login.closing(token);
            if (socket_failed && !drain_input) {
                auto& connection = found->second;
                if (!connection.socket_error) {
                    socklen_t size = sizeof(connection.socket_error);
                    if (::getsockopt(connection.fd.get(), SOL_SOCKET, SO_ERROR, &connection.socket_error, &size) != 0) {
                        connection.socket_error = errno;
                    }
                }
                if (connection.tls && connection.tls_error_kind == adcs::IoError::none) {
                    note_tls_error(connection, {adcs::IoStatus::error, 0, 0, 0, adcs::IoError::transport});
                }
                warn_once(Warning::peer_io, "Network peer I/O failed; connection closed");
            }
            if (closed) {
                const auto reason = login.must_close(token)
                    ? session_event(login.session_model(token).terminal_cause()) : close_reason;
                disconnect(found, reason);
                continue;
            }
            if (login.must_close(token)) {
                if (finish_terminal_close(found, event.events)) { continue; }
            } else if ((transport_ending && !drain_input) ||
                       (found->second.tcp_eof && login.output(token).empty())) {
                disconnect(found, socket_failed ? Event::socket_error : close_reason);
                continue;
            }
            // Apply this event's mask before waiting again, even if a large
            // fanout queued interest changes for many other connections.
            ClientQueue::erase(found->second.modified);
            refresh_client(found, Clock::now());
        }
        // Serve established clients first and resume acceptance at the next
        // listener after a budget is exhausted.
        int accepts_remaining = accept_batch;
        const auto first_listener = next_listener;
        for (std::size_t offset = 0; offset < listener_count && accepts_remaining > 0 &&
             !drain_deadline && listeners_ready() && processing(); ++offset) {
            const auto index = (first_listener + offset) % listener_count;
            if (listener_events[index] == 0) { continue; }
            if ((listener_events[index] & (EPOLLERR | EPOLLHUP)) != 0) {
                throw std::runtime_error("TCP listener failed");
            }
            // Bound both per-listener and total accept work in this turn.
            for (int batch = 0; batch < 16 && accepts_remaining > 0 && processing(); ++batch) {
                const auto now = Clock::now();
                if (!accept_budget.admit(now)) {
                    pause_listeners(std::max(now + accept_throttle_delay, accept_budget.ready_at(now)));
                    accept_rate_pauses_.fetch_add(1);
                    warn_once(Warning::accept_rate, "Network admission attempt rate reached; listeners temporarily paused");
                    break;
                }
                --accepts_remaining;
                next_listener = (index + 1) % listener_count;
                sockaddr_storage remote{};
                socklen_t remote_size = sizeof(remote);
                Fd client(::accept4(listeners[index].get(),
                                    reinterpret_cast<sockaddr*>(&remote), &remote_size,
                                    SOCK_NONBLOCK | SOCK_CLOEXEC));
                if (client.get() == -1) {
                    const int error = errno;
                    if (error == EAGAIN || error == EWOULDBLOCK) { break; }
                    if (error == EINTR || error == ECONNABORTED || error == EPROTO ||
                        error == ENETDOWN || error == ENOPROTOOPT || error == EHOSTDOWN ||
                        error == ENONET || error == EHOSTUNREACH || error == EOPNOTSUPP ||
                        error == ENETUNREACH) { continue; }
                    if (error == EMFILE || error == ENFILE || error == ENOBUFS || error == ENOMEM) {
                        logger_.error("TCP accept resource limit; retrying in one second");
                        pause_accepting("accept_resource_limit", error);
                        break;
                    }
                    throw std::system_error(error, std::generic_category(), "accept4");
                }
                admit_client(client, remote, secure_listeners[index]);
                if (!listeners_ready()) { break; }
            }
        }
    }
    if (!connections.empty()) {
        logger_.warning("Network drain deadline exceeded; closing remaining connections");
        logger_.event_json(JsonCategory::hub, "network_drain_timeout", {{"connections", connections.size()}});
    }
    while (!connections.empty()) { disconnect(connections.begin(), Event::shutdown); }
    active_.store(0);
    publish_peer_history();
    publish_users();
    logger_.event_json(JsonCategory::hub, "network_stopped", {
        {"accepted", accepted_.load()}, {"rejected", rejected_.load()}, {"closed", closed_.load()},
        {"peak_connections", peak_connections_.load()}, {"received_bytes", received_bytes_.load()}, {"sent_bytes", sent_bytes_.load()},
        {"adc_frames", adc_frames_.load()}, {"unknown_commands", adc_unknown_.load()}, {"invalid_frames", adc_invalid_.load()},
        {"keepalives", adc_keepalives_.load()}, {"tls_handshakes", adcs_handshakes_.load()}, {"tls_incomplete", adcs_incomplete_.load()},
        {"tls_handshake_rejected", tls_handshake_rejections},
        {"tls_protocol_errors", tls_errors[static_cast<std::size_t>(adcs::IoError::protocol)]},
        {"tls_transport_errors", tls_errors[static_cast<std::size_t>(adcs::IoError::transport)]},
        {"tls_unexpected_eof", tls_errors[static_cast<std::size_t>(adcs::IoError::unexpected_eof)]},
        {"tls_internal_errors", tls_errors[static_cast<std::size_t>(adcs::IoError::internal)]},
        {"tls_unacknowledged_shutdowns", tls_unacknowledged_shutdowns},
        {"security_rejected", security_rejected_.load()}, {"security_closed", security_closed_.load()},
        {"tracked_ips", tracked_ips_.load()}, {"tracked_ipv6_64", tracked_ipv6_64_.load()},
        {"tracked_ipv6_48", tracked_ipv6_48_.load()}, {"history_rejected", history_rejected_.load()},
        {"accept_rate_pauses", accept_rate_pauses_.load()}, {"tls_rate_rejected", tls_rate_rejected_.load()},
        {"input_rate_closed", input_rate_closed_.load()}, {"parser_work_closed", parser_work_closed_.load()},
        {"successful_logins", successful_logins_.load()}, {"peak_online_users", peak_online_users_.load()},
        {"accept_pauses", accept_pauses_.load()},
    });
    logger_.info("Users stopped; online=" + std::to_string(online_users_.load()) +
                 " peak_online=" + std::to_string(peak_online_users_.load()) +
                 " successful_logins=" + std::to_string(successful_logins_.load()));
    logger_.info("Network stopped; all TCP sockets closed; accepted=" + std::to_string(accepted_.load()) +
                 " rejected=" + std::to_string(rejected_.load()) +
                 " received_bytes=" + std::to_string(received_bytes_.load()) +
                 " sent_bytes=" + std::to_string(sent_bytes_.load()) +
                 " closed=" + std::to_string(closed_.load()) +
                 " peak_connections=" + std::to_string(peak_connections_.load()));
    logger_.info("Security stopped; rejected=" + std::to_string(security_rejected_.load()) +
                 " closed=" + std::to_string(security_closed_.load()));
    logger_.info("ADC stopped; frames=" + std::to_string(adc_frames_.load()) +
                 " unknown_commands=" + std::to_string(adc_unknown_.load()) +
                 " invalid_frames=" + std::to_string(adc_invalid_.load()) +
                 " keepalives=" + std::to_string(adc_keepalives_.load()));
    if (std::atomic_load(&tls_context_)) {
        logger_.info("ADCS stopped; handshakes=" + std::to_string(adcs_handshakes_.load()) +
                     " incomplete=" + std::to_string(adcs_incomplete_.load()));
    }
}

} // namespace dc24h::network
