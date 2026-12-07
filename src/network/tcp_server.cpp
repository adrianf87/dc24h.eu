#include "dc24h/network/tcp_server.hpp"
#include "dc24h/logging/logger.hpp"
#include "dc24h/adc/parser.hpp"
#include "dc24h/adc/login.hpp"
#include "dc24h/adcs/tls.hpp"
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
#include <memory>
#include <optional>
#include <stdexcept>
#include <system_error>
#include <unordered_map>
#include <utility>

namespace dc24h::network {
namespace {
using Clock = std::chrono::steady_clock;
constexpr std::chrono::seconds drain_budget{2};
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

void watch(int epoll_fd, int fd, std::uint64_t token, std::uint32_t flags) {
    epoll_event event{};
    event.events = flags;
    event.data.u64 = token;
    if (::epoll_ctl(epoll_fd, EPOLL_CTL_ADD, fd, &event) == -1) {
        system_failure("epoll_ctl ADD");
    }
}

void update_client_interest(int epoll_fd, int fd, std::uint64_t token, bool want_read, bool want_write) {
    epoll_event event{};
    event.events = (want_read ? EPOLLIN : 0U) | (want_write ? EPOLLOUT : 0U) | EPOLLRDHUP;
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

struct Connection {
    Fd fd;
    Clock::time_point last_activity;
    adc::StreamDecoder decoder;
    std::unique_ptr<adcs::Connection> tls;
    bool tls_ready{true};
    bool want_write{false};
    std::string peer_key;
    std::optional<Clock::time_point> partial_started;
    std::size_t invalid_frames{0};
    security::FrameLimiter frame_budget{1024};
    bool security_violation{false};
    std::optional<adcs::IoStatus> write_wait;
    std::array<char, read_buffer_bytes> input{};
    std::optional<Clock::time_point> output_progress;
    std::uint32_t interest{EPOLLIN | EPOLLRDHUP};
    bool security_counted{false};
    security::NegotiationBudget negotiation{65536,64};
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
    std::uint64_t handshake_calls{};
    std::optional<adcs::IoStatus> tls_close_wait{};
    bool tls_close_notify_sent{};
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
        options_.listeners.size() + options_.tls_listeners.size() > 16 ||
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
    if(!listeners_ready()){return std::nullopt;}
    if(reason.size()>admin::max_kick_reason_bytes){return admin::KickError::invalid_reason;}
    auto job=std::make_shared<KickJob>(actor,target,reason);
    {
        std::lock_guard lock(kick_mu_);
        if(kick_job_||!listeners_ready()){return std::nullopt;}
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
    return result;
}

users::PresenceDirectory TcpServer::presence() const {
    std::lock_guard lock(presence_mu_);
    return presence_;
}

bool TcpServer::reload_tls() {
    if (options_.tls_reload_hostname.empty() || !listeners_ready() || !std::atomic_load(&tls_context_)) {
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
    std::unordered_map<std::uint64_t, Connection> connections;
    // On failure close admission before RAII releases any listener or client.
    struct ReactorExit {
        std::atomic<bool>& ready;
        const std::function<void()>& draining;
        int exceptions{std::uncaught_exceptions()};
        bool begun{};
        void begin() {
            begun = true;
            if (draining) { draining(); }
            ready.store(false);
        }
        ~ReactorExit() {
            if (!begun && std::uncaught_exceptions() > exceptions) {
                try { begin(); } catch (...) { /* Preserve the reactor error. */ }
            }
            ready.store(false);
        }
    } reactor_exit{listeners_ready_, draining_callback};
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
    adc::LoginHub login(login_limits, &logger_);
    auto next_hublist_sample = Clock::time_point{};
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
        users::PresenceDirectory directory;
        login.sessions().export_presence(directory);
        if (presence_mu_.try_lock()) {
            presence_ = directory;
            presence_mu_.unlock();
        }
    };
    // Publish the final committed model totals before LoginHub destruction,
    // including an exceptional reactor exit. Never expose models to API threads.
    struct PublishOnExit {
        decltype(publish_users)& publish;
        ~PublishOnExit() { publish(); }
    } publish_on_exit{publish_users};
    security::PeerLimiter peer_limiter(options_.security);
    users::SessionIds session_ids(static_cast<std::uint64_t>(listeners.size()+1));
    std::array<epoll_event, 64> events{};
    bool accepting = true;
    Clock::time_point resume_accepting{};
    std::optional<Clock::time_point> drain_deadline;
    const auto processing = [&] { return drain_deadline ? Clock::now() < *drain_deadline : !stop_.stop_requested(); };

    enum class Warning { invalid_frame, connection_limit, idle, tls_failure, handshake_timeout, peer_io, admission_quota, frame_quota, partial_frame, login_timeout, output_timeout, negotiation_limit, identity_limit, authentication_limit, session_id_limit, session_limit, tcp_protection, count };
    std::array<std::optional<Clock::time_point>, static_cast<std::size_t>(Warning::count)> last_warnings{};
    auto warn_once = [&](Warning category, std::string_view message) {
        const auto now = Clock::now();
        auto& last = last_warnings[static_cast<std::size_t>(category)];
        if (!last || now - *last >= std::chrono::seconds(5)) {
            last = now;
            logger_.warning(message);
        }
    };

    auto pause_accepting = [&] {
        for (const auto& listener : listeners) {
            if (::epoll_ctl(epoll.get(), EPOLL_CTL_DEL, listener.get(), nullptr) == -1) {
                system_failure("pause TCP listener");
            }
        }
        accepting = false;
        resume_accepting = Clock::now() + std::chrono::seconds(1);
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
            d.tls_close_notify_sent = connection.tls_close_notify_sent;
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
    auto expire = [&](auto iterator, Clock::time_point now) {
        auto& connection = iterator->second;
        if (login.closing(iterator->first)) {
            if (now - *login.session_model(iterator->first).timeline().closing >= options_.security.close_timeout) {
                disconnect(iterator, Event::close_timeout);
                return true;
            }
            return false; // Absolute terminal drain replaces input/login/idle timers.
        }
        const auto& session = login.session_model(iterator->first);
        const auto age = now - session.timeline().accepted;
        const bool handshake = connection.tls && !connection.tls_ready;
        const bool handshake_expired = handshake &&
            age >= options_.security.tls_handshake_timeout;
        const bool partial_expired = connection.partial_started &&
            now - *connection.partial_started >= options_.security.partial_frame_timeout;
        const auto idle_timeout = active_settings->idle_timeout.count() == 0 && !session.was_ready()
            ? default_idle_timeout : active_settings->idle_timeout;
        const bool idle_expired = idle_timeout.count() != 0 && now - connection.last_activity >= idle_timeout;
        const bool login_expired = !session.was_ready() && age >= options_.security.login_timeout;
        const bool output_expired = connection.output_progress &&
            now - *connection.output_progress >= options_.security.output_timeout;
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
    auto finish_terminal_close = [&](auto iterator, std::uint32_t readiness, bool transport_failed = false) {
        const auto id = iterator->first;
        auto& connection = iterator->second;
        const auto& session = login.session_model(id);
        const auto reason = session_event(session.terminal_cause());
        if (reason == Event::output_limit) { count_security_close(connection); }
        if (!transport_failed && !session.immediate() && connection.tls && connection.tls_ready &&
            !connection.write_wait && !connection.want_write) {
            // The TLS alert shares the deadline with any terminal ADC output.
            if (expire(iterator, Clock::now())) { return true; }
            if (const auto wait = connection.tls_close_wait) {
                const auto required_events = *wait == adcs::IoStatus::want_read ? EPOLLIN | EPOLLRDHUP : EPOLLOUT;
                if ((readiness & required_events) == 0) { return false; }
            }
            const auto result = connection.tls->send_close_notify();
            if (result.status == adcs::IoStatus::want_read || result.status == adcs::IoStatus::want_write) {
                connection.tls_close_wait = result.status;
                return false;
            }
            connection.tls_close_notify_sent = result.status == adcs::IoStatus::complete;
            if (!connection.tls_close_notify_sent) {
                connection.tls_error = result.ssl_error;
                connection.openssl_error = result.openssl_error;
            }
        }
        disconnect(iterator, reason);
        return true;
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
        listeners_ready_.store(true);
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
        if (!accepting && Clock::now() >= resume_accepting) {
            for (std::size_t i = 0; i < listeners.size(); ++i) {
                watch(epoll.get(), listeners[i].get(), i + 1, EPOLLIN);
            }
            accepting = true;
            logger_.event_json(JsonCategory::hub, "listeners_resumed");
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
                }
            } else {
                update_running_hub();
            }
        }
        if (drain_deadline && (!processing() || connections.empty())) { break; }
        // A relay can queue output for a peer other than the current event.
        // Refresh every interest before waiting; never poll EPOLLOUT without work.
        for (auto it = connections.begin(); it != connections.end();) {
            auto current = it++;
            const auto id = current->first;
            auto& connection = current->second;
            if (login.must_close(id) && finish_terminal_close(current, 0)) { continue; }
            const bool pending = !login.output(id).empty();
            if (pending && !connection.output_progress) { connection.output_progress = Clock::now(); }
            if (!pending) { connection.output_progress.reset(); }
            bool read = !connection.want_write && !login.closing(id);
            bool write = connection.want_write || (connection.tls_ready && pending);
            if (const auto wait = connection.tls_close_wait ? connection.tls_close_wait : connection.write_wait) {
                read = *wait == adcs::IoStatus::want_read;
                write = *wait == adcs::IoStatus::want_write;
            }
            const auto interest = (read ? EPOLLIN : 0U) | (write ? EPOLLOUT : 0U) | EPOLLRDHUP;
            if (interest != connection.interest) {
                update_client_interest(epoll.get(), connection.fd.get(), id, read, write);
                connection.interest = interest;
            }
        }
        if (drain_deadline && (!processing() || connections.empty())) { break; }
        // SSL_pending bytes have no corresponding kernel readiness event. Schedule
        // them explicitly while retaining the bounded per-client read budget.
        std::vector<epoll_event> buffered;
        for (const auto& [client_token, connection] : connections) {
            if (connection.tls && connection.tls_ready && !connection.want_write && !connection.write_wait &&
                connection.tls->pending() && !login.closing(client_token)) {
                epoll_event ready{};
                ready.events = EPOLLIN;
                ready.data.u64 = client_token;
                buffered.push_back(ready);
            }
        }
        publish_users();
        if (busy_from) {
            const auto elapsed = Clock::now() - *busy_from;
            if (elapsed >= Clock::duration::zero()) {
                const auto milliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count();
                note_reactor(milliseconds > 0 ? static_cast<std::uint64_t>(milliseconds) : 0);
            }
            busy_from.reset();
        }
        int timeout = buffered.empty() ? 250 : 0;
        if (drain_deadline) {
            const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(*drain_deadline - Clock::now()).count();
            timeout = static_cast<int>(std::clamp<decltype(remaining)>(remaining, 0, timeout));
        }
        const int count = ::epoll_wait(epoll.get(), events.data(), static_cast<int>(events.size()), timeout);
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
        std::vector<epoll_event> ready(events.begin(), events.begin() + count);
        for (const auto& pending : buffered) {
            if (std::none_of(ready.begin(), ready.begin() + count, [&](const auto& event) {
                    return event.data.u64 == pending.data.u64;
                })) {
                ready.push_back(pending);
            }
        }
        for (const auto& event : ready) {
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
                if (drain_deadline || !accepting) { continue; }
                if ((event.events & (EPOLLERR | EPOLLHUP)) != 0) {
                    throw std::runtime_error("TCP listener failed");
                }
                // Bounded batches keep a connection flood from starving shutdown/read events.
                for (int batch = 0; batch < 64 && !stop_.stop_requested(); ++batch) {
                    sockaddr_storage remote{};
                    socklen_t remote_size = sizeof(remote);
                    Fd client(::accept4(listeners[static_cast<std::size_t>(token - 1)].get(),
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
                            logger_.event_json(JsonCategory::hub, "listeners_paused", {
                                {"reason", "accept_resource_limit"}, {"socket_error", static_cast<unsigned>(error)},
                            });
                            pause_accepting();
                            break;
                        }
                        throw std::system_error(error, std::generic_category(), "accept4");
                    }
                    const bool secure = secure_listeners[static_cast<std::size_t>(token - 1)];
                    const auto log_refused = [&](std::string_view reason, int error = 0) noexcept {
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
                        log_refused("connection_limit");
                        rejected_.fetch_add(1);
                        warn_once(Warning::connection_limit, "Network connection limit reached; excess peer rejected");
                        continue; // RAII closes this excess client, without per-client log flooding.
                    }
                    if (login.sessions().size() >= login.sessions().capacity()) {
                        log_refused("session_limit");
                        rejected_.fetch_add(1);
                        warn_once(Warning::session_limit,"User session limit reached; excess peer rejected");
                        continue; // No TLS, quota, model, SID or transport token allocated.
                    }
                    const auto admitted_at = Clock::now();
                    const auto key = peer_identity(remote);
                    if(current_bans&&current_bans->ip(std::string_view(key).substr(2),bans::Directory::now())){
                        log_refused("ip_banned");
                        rejected_.fetch_add(1);security_rejected_.fetch_add(1);
                        continue; // Drop banned addresses before TLS/model/SID allocation; no payload logs.
                    }
                    if (!peer_limiter.admit(key, admitted_at)) {
                        log_refused("admission_quota");
                        rejected_.fetch_add(1);
                        security_rejected_.fetch_add(1);
                        warn_once(Warning::admission_quota, "Security admission or pending-login quota reached; peer rejected");
                        continue;
                    }
                    const auto allocated = session_ids.acquire();
                    if (!allocated) {
                        log_refused("session_id_limit");
                        peer_limiter.release(key);rejected_.fetch_add(1);
                        warn_once(Warning::session_id_limit,"Session identifier space exhausted; peer rejected");
                        continue;
                    }
                    const auto client_token = allocated->value();
                    if (!protect_tcp_socket(client.get(), tcp_user_timeout)) {
                        log_refused("tcp_protection_failed", errno);
                        peer_limiter.release(key);
                        rejected_.fetch_add(1);
                        warn_once(Warning::tcp_protection, "TCP socket protection failed; peer rejected");
                        continue;
                    }
                    std::unique_ptr<adcs::Connection> tls;
                    if (secure) {
                        try {
                            const auto context = std::atomic_load(&tls_context_);
                            tls = std::make_unique<adcs::Connection>(*context, client.get());
                        } catch (const std::exception&) {
                            peer_limiter.release(key);
                            rejected_.fetch_add(1);
                            log_refused("tls_initialization_failed");
                            warn_once(Warning::tls_failure, "ADCS session initialization failed; peer rejected");
                            continue; // A failed peer session must not stop the listener.
                        }
                    }
                    try {
                        watch(epoll.get(), client.get(), client_token, EPOLLIN | EPOLLRDHUP);
                    } catch (const std::system_error& error) {
                        peer_limiter.release(key);
                        if (error.code().value() != ENOMEM && error.code().value() != ENOSPC) { throw; }
                        rejected_.fetch_add(1);
                        log_refused("epoll_resource_limit", error.code().value());
                        logger_.event_json(JsonCategory::hub, "listeners_paused", {
                            {"reason", "epoll_resource_limit"},
                        });
                        logger_.error("TCP epoll watch resource limit; retrying in one second");
                        pause_accepting();
                        break;
                    }
                    connections.emplace(client_token, Connection{
                        std::move(client), admitted_at, {}, std::move(tls), !secure, false,
                        key, std::nullopt, 0,
                        security::FrameLimiter(options_.security.max_frames_per_second), false, {}, {}, {}, EPOLLIN | EPOLLRDHUP, false,
                        security::NegotiationBudget(options_.security.max_login_bytes,options_.security.max_login_frames),false,false});
                    login.connect(client_token, std::string_view(key).substr(2),
                                  secure ? users::Transport::adcs : users::Transport::adc, admitted_at);
                    const auto active = active_.fetch_add(1) + 1;
                    peak_connections_.store(std::max(peak_connections_.load(), active));
                    accepted_.fetch_add(1);
                    logger_.connection(Event::accepted, client_token, secure);
                    if (logger_.connection_json_enabled()) {
                        auto& entry = connections.at(client_token);
                        entry.peer_port = peer_port(remote);
                        try { entry.local_endpoint = bound_address(entry.fd.get()); } catch (...) {}
                        log_peer("accepted", client_token, entry);
                    }
                }
                continue;
            }
            const auto found = connections.find(token);
            if (found == connections.end()) { continue; } // stale event from a closed connection
            // Check absolute deadlines before allowing newly readable bytes to
            // complete a frame or restart an idle timer.
            if (expire(found, Clock::now())) { continue; }
            const bool trace = logger_.connection_json_enabled();
            std::size_t frame_input_bytes{};
            const adc::StreamDecoder::Sink record_frame = [&](adc::ParseResult result) {
                auto& connection = found->second;
                if (!connection.frame_budget.admit(Clock::now())) {
                    connection.security_violation = true;
                    log_adc_input(logger_, "adc_frame_dropped", token, connection, frame_input_bytes, "frame_quota");
                    return;
                }
                if (!login.session_model(token).was_ready() && !login.closing(token) && !connection.negotiation.admit_frame()) {
                    connection.security_violation = connection.negotiation_violation = true;
                    log_adc_input(logger_, "adc_frame_dropped", token, connection, frame_input_bytes, "negotiation_frame_limit");
                    return;
                }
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
            auto close_reason = Event::peer_closed;
            auto change_interest = [&](bool write) {
                found->second.want_write = write;
            };
            const auto close_on_tls_notify = [&] {
                change_interest(false);
                begin_close(found, adc::CloseReason::tls_closed, Clock::now());
            };
            if (found->second.tls && !found->second.tls_ready) {
                auto& connection = found->second;
                if ((event.events & (EPOLLRDHUP | EPOLLHUP)) != 0 && (event.events & EPOLLERR) == 0 &&
                    connection.tls->transport_received() == 0) {
                    // A TCP-only probe can disconnect without ever starting TLS.
                    // Let OpenSSL handle any bytes still queued before the FIN.
                    char byte;
                    if (::recv(connection.fd.get(), &byte, sizeof(byte), MSG_PEEK) == 0) {
                        disconnect(found, Event::peer_closed);
                        continue;
                    }
                }
                ++found->second.handshake_calls;
                const auto result = found->second.tls->handshake();
                found->second.tls_error = result.ssl_error;
                found->second.openssl_error = result.openssl_error;
                if (expire(found, Clock::now())) { continue; }
                if (result.status == adcs::IoStatus::complete) {
                    found->second.tls_ready = true;
                    login.transport_ready(token, Clock::now(), found->second.tls->negotiated_version());
                    found->second.last_activity = Clock::now();
                    adcs_handshakes_.fetch_add(1);
                    logger_.connection(Event::tls_ready, token, true);
                    log_peer("tls_ready", token, found->second);
                    change_interest(false);
                } else if (result.status == adcs::IoStatus::want_write) {
                    change_interest(true);
                } else if (result.status == adcs::IoStatus::want_read) {
                    change_interest(false);
                } else {
                    closed = true;
                    close_reason = Event::tls_handshake_failed;
                    found->second.tls_error = result.ssl_error;
                    found->second.openssl_error = result.openssl_error;
                    warn_once(Warning::tls_failure, "ADCS handshake failed; connection closed");
                }
            }
            // Retry a pinned SSL write before any SSL_read. Queue storage and
            // the byte range stay unchanged across WANT_READ/WANT_WRITE.
            auto flush_output = [&] {
                auto& connection = found->second;
                if (!connection.tls_ready || connection.want_write) { return; }
                if (connection.write_wait &&
                    (event.events & (*connection.write_wait == adcs::IoStatus::want_read ? EPOLLIN : EPOLLOUT)) == 0) { return; }
                const auto& session = login.session_model(token);
                for (int batch = 0; batch < 8 && processing(); ++batch) {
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
                            connection.tls_error = result.ssl_error;
                            connection.openssl_error = result.openssl_error;
                            if (result.status == adcs::IoStatus::closed) { close_on_tls_notify(); }
                            else { closed = true; close_reason = Event::write_error; }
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
            if (!closed && found->second.tls_ready && !found->second.want_write) { flush_output(); }
            const bool readable = found->second.want_write ? (event.events & EPOLLOUT) != 0 :
                (event.events & EPOLLIN) != 0 || (found->second.tls && found->second.tls->pending());
            if (!closed && found->second.tls_ready && !found->second.write_wait &&
                (!login.closing(token) || found->second.want_write) && readable) {
                for (int batch = 0; batch < 8 && processing(); ++batch) {
                    if (expire(found, Clock::now())) { removed = true; break; }
                    std::size_t size = 0;
                    if (found->second.tls) {
                        const auto result = found->second.tls->receive(found->second.input.data(), found->second.input.size());
                        if (result.status == adcs::IoStatus::complete) {
                            size = result.bytes;
                            change_interest(false);
                        } else if (result.status == adcs::IoStatus::want_read ||
                                   result.status == adcs::IoStatus::want_write) {
                            change_interest(result.status == adcs::IoStatus::want_write);
                            break;
                        } else {
                            found->second.tls_error = result.ssl_error;
                            found->second.openssl_error = result.openssl_error;
                            if (result.status == adcs::IoStatus::closed) {
                                close_on_tls_notify();
                            } else {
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
                            closed = true;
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
                    found->second.received += size;
                    if (login.closing(token)) {
                        // Finish an existing SSL_read WANT_WRITE dependency,
                        // then discard plaintext and resume terminal output.
                        received_bytes_.fetch_add(static_cast<std::uint64_t>(size));
                        break;
                    }
                    if (expire(found, Clock::now())) { removed = true; break; }
                    received_bytes_.fetch_add(static_cast<std::uint64_t>(size));
                    found->second.last_activity = Clock::now();
                    // At most one decoder result per segment. Stop immediately
                    // after a quota breach rather than parsing the remainder.
                    auto input = std::string_view(found->second.input.data(), size);
                    while (!input.empty() && !found->second.security_violation) {
                        if (expire(found, Clock::now())) { removed = true; break; }
                        const auto lf = input.find('\n');
                        const auto length = lf == std::string_view::npos ? input.size() : lf + 1;
                        auto& connection = found->second;
                        if (!login.session_model(token).was_ready() && !login.closing(token) && !connection.negotiation.admit_bytes(length)) {
                            connection.security_violation = connection.negotiation_violation = true;
                            log_adc_input(logger_, "adc_frame_dropped", token, connection, length, "negotiation_byte_limit");
                            break; // Includes unfinished/discarded bytes, before decoder allocation/work.
                        }
                        if (!connection.partial_started) { connection.partial_started = Clock::now(); }
                        if (trace) { frame_input_bytes = connection.decoder.buffered_bytes() + length; }
                        connection.decoder.feed(input.substr(0, length), record_frame);
                        if (!connection.decoder.in_progress()) { connection.partial_started.reset(); }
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
                            warn_once(Warning::frame_quota, "Security frame quota reached; connection closed");
                            begin_close(found, adc::CloseReason::security_quota, Clock::now());
                        }
                        break;
                    }
                }
            }
            if (removed) { continue; }
            if (!closed && !found->second.write_wait) { flush_output(); }
            const bool socket_failed = (event.events & (EPOLLERR | EPOLLHUP)) != 0;
            if (trace && (event.events & EPOLLERR) != 0 && found->second.socket_error == 0) {
                int error{};
                socklen_t size = sizeof(error);
                if (::getsockopt(found->second.fd.get(), SOL_SOCKET, SO_ERROR, &error, &size) == 0) {
                    found->second.socket_error = error;
                }
            }
            if (login.must_close(token)) {
                (void)finish_terminal_close(found, event.events, closed || socket_failed);
            } else if (closed || socket_failed) {
                if (!closed) { warn_once(Warning::peer_io, "Network peer I/O failed; connection closed"); }
                disconnect(found, closed ? close_reason : Event::socket_error);
            }
        }
        const auto now = Clock::now();
        for (auto it = connections.begin(); it != connections.end();) {
            auto current = it++;
            (void)expire(current, now);
        }
    }
    if (!connections.empty()) {
        logger_.warning("Network drain deadline exceeded; closing remaining connections");
        logger_.event_json(JsonCategory::hub, "network_drain_timeout", {{"connections", connections.size()}});
    }
    while (!connections.empty()) { disconnect(connections.begin(), Event::shutdown); }
    active_.store(0);
    publish_users();
    logger_.event_json(JsonCategory::hub, "network_stopped", {
        {"accepted", accepted_.load()}, {"rejected", rejected_.load()}, {"closed", closed_.load()},
        {"peak_connections", peak_connections_.load()}, {"received_bytes", received_bytes_.load()}, {"sent_bytes", sent_bytes_.load()},
        {"adc_frames", adc_frames_.load()}, {"unknown_commands", adc_unknown_.load()}, {"invalid_frames", adc_invalid_.load()},
        {"keepalives", adc_keepalives_.load()}, {"tls_handshakes", adcs_handshakes_.load()}, {"tls_incomplete", adcs_incomplete_.load()},
        {"security_rejected", security_rejected_.load()}, {"security_closed", security_closed_.load()},
        {"successful_logins", successful_logins_.load()}, {"peak_online_users", peak_online_users_.load()},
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
