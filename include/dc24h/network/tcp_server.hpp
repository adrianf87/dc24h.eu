#pragma once

#include "dc24h/hublist/settings.hpp"
#include "dc24h/bans/bans.hpp"
#include "dc24h/admin/kick.hpp"
#include "dc24h/admin/live_moderation.hpp"
#include "dc24h/admin/mute.hpp"
#include "dc24h/adc/output_limits.hpp"

#include "dc24h/security/limits.hpp"
#include "dc24h/security/authentication_limits.hpp"
#include "dc24h/security/roles.hpp"
#include "dc24h/users/limits.hpp"
#include "dc24h/chat/settings.hpp"
#include "dc24h/hub/profile.hpp"
#include "dc24h/search/security.hpp"
#include "dc24h/transfers/security.hpp"
#include "dc24h/search/statistics.hpp"
#include "dc24h/chat/statistics.hpp"
#include "dc24h/transfers/statistics.hpp"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
#include <vector>

namespace dc24h::logging { class Logger; }
namespace dc24h::admin { class LiveHubCommands; }
namespace dc24h::adc { class AuthenticationSource; class LoginHub; }
namespace dc24h::adcs { class Context; }

namespace dc24h::network {

struct Endpoint {
    std::string address;
    std::uint16_t port;
};

// Numeric IPv4:port or [IPv6]:port. Port 0 requests an ephemeral port.
[[nodiscard]] Endpoint parse_endpoint(std::string_view text);

// Kernel listen queue cap. The kernel may still use a smaller somaxconn.
inline constexpr int listen_backlog = 128;
// Requested SO_RCVBUF and SO_SNDBUF. Linux reports about twice this value.
inline constexpr int socket_buffer_bytes = 65536;
// Time allowed for unacknowledged TCP data, independent of ADC idle policy.
inline constexpr std::chrono::seconds tcp_user_timeout{120};
inline constexpr std::chrono::seconds default_idle_timeout{600};
inline constexpr std::chrono::seconds max_idle_timeout{86400};
// One plaintext or decrypted read. The ADC decoder has its own frame cap.
inline constexpr std::size_t read_buffer_bytes = 8192;

// Caps the kernel send and receive buffers and sets TCP_USER_TIMEOUT.
// Returns false for a bad descriptor or timeout, or when a setsockopt fails.
// A false result may have applied an earlier option; the caller closes the socket.
[[nodiscard]] bool protect_tcp_socket(int fd, std::chrono::milliseconds user_timeout) noexcept;

struct LiveSettings {
    LiveSettings(std::chrono::seconds idle, const chat::Settings& settings)
        : idle_timeout(idle), chat_policy(settings.policy),
          welcome(settings.welcome_enabled ? std::optional{settings.welcome_message} : std::nullopt),
          motd(settings.motd.empty() ? std::nullopt : std::optional{settings.motd}) {}

    std::chrono::seconds idle_timeout;
    chat::Policy chat_policy;
    std::optional<std::string> welcome, motd;
};

struct Options {
    std::vector<Endpoint> listeners{{"127.0.0.1", 1511}};
    std::vector<Endpoint> tls_listeners{};
    std::string tls_certificate;
    std::string tls_private_key;
    std::string tls_reload_hostname;
    std::size_t max_connections{1024};
    // Ready sessions count reads and writes as activity. Zero disables their idle expiry.
    std::chrono::seconds idle_timeout{default_idle_timeout};
    security::Limits security{};
    security::AuthenticationLimits authentication_limits{};
    security::RolePolicy roles{};
    std::shared_ptr<const bans::Directory> bans{};
    users::Limits users{};
    chat::Settings chat{};
    search::SecuritySettings search{};
    transfers::SecuritySettings transfers{};
    std::shared_ptr<const adc::AuthenticationSource> authentication{};
    std::shared_ptr<admin::LiveModeration> moderation{};
    std::function<std::shared_ptr<const hub::Profile>()> current_hub_profile;
    std::function<std::shared_ptr<const hublist::Settings>()> current_hublist;
    std::function<std::shared_ptr<const LiveSettings>()> current_live_settings;
    std::shared_ptr<admin::LiveHubCommands> hub_commands;
    std::string maxmind_directory;
    std::size_t output_per_client_bytes{adc::default_client_output_bytes};
};

struct Statistics {
    std::size_t active;
    std::uint64_t accepted;
    std::uint64_t rejected;
    std::uint64_t received_bytes;
    std::uint64_t adc_frames;
    std::uint64_t adc_unknown;
    std::uint64_t adc_invalid;
    std::uint64_t adc_keepalives;
    std::uint64_t adcs_handshakes;
    std::uint64_t adcs_incomplete;
    std::uint64_t security_rejected;
    std::uint64_t security_closed;
    std::uint64_t closed{};
    std::uint64_t sent_bytes{};
    std::size_t peak_connections{};
    std::size_t online_users{};
    std::size_t peak_online_users{};
    std::uint64_t successful_logins{};
    // Current phase gauges and accept-to-ready latency. Independently sampled.
    std::uint64_t sessions_accepted{}, sessions_negotiating{}, sessions_identified{};
    std::uint64_t sessions_ready{}, sessions_closing{}, sessions_closed{};
    std::uint64_t sessions_created{}, sessions_completed{};
    std::uint64_t login_samples{}, login_last_ms{}, login_max_ms{};
    // Milliseconds of reactor work between waits. Not a client round trip.
    std::uint64_t reactor_samples{}, reactor_last_ms{}, reactor_max_ms{};
    chat::Statistics chat{};
    search::Statistics search{};
    transfers::Statistics transfers{};
    admin::KickStatistics kick{};
    admin::MuteStatistics mute{};
    bans::RefreshStatistics ban_refresh{};
    bool listeners_started{}, accepting{}, accept_cooldown{}, connection_capacity_available{};
    std::uint64_t accept_pauses{};
    security::TransportStatistics transport_security{};
    std::optional<users::CapacityStatus> user_capacity_status{};
    std::optional<std::int64_t> observed_unix_ms{};
    std::optional<std::chrono::steady_clock::time_point> observed_at{};
};

class TcpServer final {
public:
    explicit TcpServer(logging::Logger& logger, Options options = {});
    ~TcpServer();
    TcpServer(const TcpServer&) = delete;
    TcpServer& operator=(const TcpServer&) = delete;

    // Blocking and single-use; all sockets are owned by this calling thread.
    // Join run() before destroying this object or its logger.
    // The draining callback also begins shutdown on reactor failure.
    void run(const std::function<void()>& ready = {}, const std::function<void()>& draining = {});
    // Thread-safe, idempotent, retained before run(). Wakes epoll via eventfd.
    void request_stop() noexcept;
    // Atomic counters; fields are independently sampled, not a transaction.
    [[nodiscard]] Statistics statistics() const noexcept;
    // Startup completed and the entire configured listener set is watched.
    // False during accept cooldown and shutdown. Independent of free slots.
    [[nodiscard]] bool listeners_ready() const noexcept {
        return listener_state_.load() == ListenerState::accepting && !stop_.stop_requested();
    }
    // Startup completed and the sockets are still bound, including cooldown.
    [[nodiscard]] bool listeners_started() const noexcept {
        return listener_state_.load() != ListenerState::inactive && !stop_.stop_requested();
    }
    // Read after run() returns. A verified Owner requested an orderly restart.
    [[nodiscard]] bool restart_requested() const noexcept { return restart_requested_; }
    // Called by the private API worker. Only a fully validated context is published.
    [[nodiscard]] bool reload_tls();
    // Worker publishes only complete immutable SQL snapshots; reactor owns application.
    void publish_bans(std::shared_ptr<const bans::Directory> policy) noexcept;
    void publish_authentication(std::shared_ptr<const adc::AuthenticationSource> policy) noexcept;
    void note_ban_refresh(bool success) noexcept;
    // Bounded single-slot handoff; the reactor alone changes live sessions.
    [[nodiscard]] bool run_moderation(std::function<void(adc::LoginHub&)> action);
    // Plain copy of ready sessions. The mutex guards this copy only.
    // Session models stay on the reactor thread.
    [[nodiscard]] users::PresenceDirectory presence() const;
    [[nodiscard]] std::optional<hublist::Statistics> hublist_statistics(
        const std::shared_ptr<const hublist::Settings>& settings) const;

private:
    bool restart_requested_{};
    struct ModerationJob;
    struct Reactor;
    void wake_reactor() noexcept;
    std::mutex moderation_mu_;
    std::shared_ptr<ModerationJob> moderation_job_;
    logging::Logger& logger_;
    Options options_;
    int wake_fd_{-1};
    std::stop_source stop_;
    std::atomic<bool> used_{false};
    enum class ListenerState { inactive, accepting, cooldown };
    std::atomic<ListenerState> listener_state_{ListenerState::inactive};
    std::atomic<std::uint64_t> accept_pauses_{0};
    std::atomic<std::uint64_t> tracked_ips_{0}, tracked_ipv6_64_{0}, tracked_ipv6_48_{0};
    std::atomic<std::uint64_t> history_rejected_{0}, accept_rate_pauses_{0}, tls_rate_rejected_{0};
    std::atomic<std::uint64_t> input_rate_closed_{0}, parser_work_closed_{0};
    mutable std::mutex hublist_mu_;
    std::shared_ptr<const hublist::Settings> sampled_hublist_;
    hublist::Statistics hublist_statistics_;
    // Use the shared_ptr atomic free functions for compatibility with libstdc++ 11.
    std::shared_ptr<const adcs::Context> tls_context_;
    std::shared_ptr<const bans::Directory> pending_bans_;
    std::shared_ptr<const adc::AuthenticationSource> pending_authentication_;
    std::atomic<bool> ban_degraded_{false};
    std::atomic<std::uint64_t> ban_reads_{0},ban_failures_{0},ban_applied_{0},ban_closed_{0};
    std::atomic<bans::Timestamp> ban_last_success_{0};
    std::atomic<std::size_t> active_{0};
    std::atomic<std::uint64_t> accepted_{0};
    std::atomic<std::uint64_t> rejected_{0};
    std::atomic<std::uint64_t> received_bytes_{0};
    std::atomic<std::uint64_t> adc_frames_{0};
    std::atomic<std::uint64_t> adc_unknown_{0};
    std::atomic<std::uint64_t> adc_invalid_{0};
    std::atomic<std::uint64_t> adc_keepalives_{0};
    std::atomic<std::uint64_t> adcs_handshakes_{0};
    std::atomic<std::uint64_t> adcs_incomplete_{0};
    std::atomic<std::uint64_t> security_rejected_{0};
    std::atomic<std::uint64_t> security_closed_{0};
    std::atomic<std::uint64_t> closed_{0}, sent_bytes_{0};
    std::atomic<std::size_t> peak_connections_{0}, online_users_{0}, peak_online_users_{0};
    std::atomic<std::uint64_t> successful_logins_{0};
    std::atomic<std::uint64_t> sessions_accepted_{0}, sessions_negotiating_{0}, sessions_identified_{0};
    std::atomic<std::uint64_t> sessions_closing_{0}, sessions_closed_{0};
    std::atomic<std::uint64_t> sessions_created_{0}, sessions_completed_{0};
    std::atomic<std::uint64_t> login_samples_{0}, login_last_ms_{0}, login_max_ms_{0};
    std::atomic<std::uint64_t> reactor_samples_{0}, reactor_last_ms_{0}, reactor_max_ms_{0};
    std::atomic<std::int64_t> observed_unix_ms_{0};
    std::atomic<std::chrono::steady_clock::time_point> observed_at_{};
    std::array<std::atomic<std::uint64_t>, chat::statistic_names.size()> chat_statistics_{};
    std::array<std::atomic<std::uint64_t>, search::statistic_names.size()> search_statistics_{};
    std::atomic<std::uint64_t> tracked_searches_{};
    std::array<std::atomic<std::uint64_t>, transfers::statistic_names.size()> transfer_statistics_{};
    std::array<std::atomic<std::uint64_t>, admin::kick_statistic_names.size()> kick_statistics_{};
    std::array<std::atomic<std::uint64_t>, admin::mute_statistic_names.size()> mute_statistics_{};
    mutable std::mutex user_snapshot_mu_;
    users::PresenceDirectory presence_{};
    std::optional<users::CapacityStatus> user_capacity_status_{};
};

} // namespace dc24h::network
