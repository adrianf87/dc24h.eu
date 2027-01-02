#pragma once

#include "dc24h/chat/policy.hpp"
#include "dc24h/adcs/keyprint.hpp"
#include "dc24h/chat/statistics.hpp"
#include "dc24h/admin/kick.hpp"
#include "dc24h/bans/bans.hpp"
#include "dc24h/admin/mute.hpp"
#include "dc24h/transfers/statistics.hpp"
#include "dc24h/transfers/security.hpp"
#include "dc24h/search/statistics.hpp"
#include "dc24h/search/security.hpp"
#include "dc24h/api/configuration.hpp"
#include "dc24h/security/limits.hpp"
#include "dc24h/users/limits.hpp"

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>

namespace dc24h::logging { class Logger; }

namespace dc24h::api {
struct Request;
struct Options {
    bool enabled{false};
    std::string socket_path;
    std::string token_file;
    unsigned int max_connections{16};
    unsigned int request_timeout{2};
    // Set only by the Stage IV account service from its supervisor.
    int webadmin_hub_pid{};
};
void validate(const Options& options);

struct PolicyRefreshObservation {
    std::optional<std::chrono::system_clock::time_point> checked_at;
    std::optional<std::chrono::system_clock::time_point> last_success_at;
    bool healthy{true};

    // Return true for a new failure or the first success after a failure.
    bool record(bool success, std::chrono::system_clock::time_point now) noexcept {
        const bool changed = healthy != success;
        healthy = success;
        checked_at = now;
        if (success) { last_success_at = now; }
        return changed;
    }
};

struct DatabaseObservation {
    bool reachable;
    std::chrono::system_clock::time_point checked_at;
    PolicyRefreshObservation ban_scheduler{};
    struct SchedulerWait {
        std::chrono::system_clock::time_point since;
        std::chrono::steady_clock::time_point started;
    };
    std::optional<SchedulerWait> ban_scheduler_wait{};

    struct Change { bool reachability; bool scheduler; };
    Change record(bool connected, std::optional<bool> scheduled, std::chrono::system_clock::time_point now,
        std::chrono::steady_clock::time_point monotonic_now = std::chrono::steady_clock::now()) noexcept {
        const bool changed = reachable != connected;
        reachable = connected;
        checked_at = now;
        if (!scheduled) {
            if (!ban_scheduler_wait) { ban_scheduler_wait = SchedulerWait{now, monotonic_now}; }
            return {changed, false};
        }
        ban_scheduler_wait.reset();
        return {changed, ban_scheduler.record(*scheduled, now)};
    }
};

struct Snapshot {
    bool core_running{};
    std::uint64_t uptime_seconds{};
    std::uint64_t active_connections{};
    std::uint64_t accepted_connections{};
    std::uint64_t adc_frames{};
    std::uint64_t adcs_handshakes{};
    std::uint64_t security_rejected{};
    std::uint64_t security_closed{};
    bool database_enabled{};
    std::uint64_t rejected_connections{}, closed_connections{}, received_bytes{}, sent_bytes{};
    std::uint64_t peak_connections{}, online_users{}, peak_online_users{}, successful_logins{};
    chat::Statistics chat{};
    search::Statistics search{};
    search::SecuritySettings search_settings{};
    transfers::Statistics transfers{};
    transfers::SecuritySettings transfer_settings{};
    std::optional<ConfigurationSnapshot> configuration{};
    admin::KickStatistics kick{};
    admin::MuteStatistics mute{};
    // One process sample and session gauges. Independently sampled. Not a history.
    bool process_available{};
    std::uint64_t cpu_user_ms{}, cpu_system_ms{}, cpu_window_ms{}, cpu_delta_ms{}, rss_bytes{};
    std::uint64_t sessions_accepted{}, sessions_negotiating{}, sessions_identified{};
    std::uint64_t sessions_ready{}, sessions_closing{}, sessions_closed{};
    std::uint64_t sessions_created{}, sessions_completed{};
    std::uint64_t login_samples{}, login_last_ms{}, login_max_ms{};
    std::uint64_t reactor_samples{}, reactor_last_ms{}, reactor_max_ms{};
    bool listeners_ready{};
    bans::RefreshStatistics ban_refresh{};
    std::string hub_name;
    bool hub_name_editable{};
    std::string hub_description;
    std::string hub_topic;
    bool hub_profile_editable{};
    std::string bot_nickname;
    std::string bot_description;
    std::optional<users::ShareLimits> share_limits{};
    std::optional<users::UserCapacity> user_capacity{};
    std::optional<bool> hub_send_user_info{};
    bool listeners_started{}, accept_cooldown{}, connection_capacity_available{};
    std::uint64_t accept_pauses{};
    security::TransportStatistics transport_security{};
    std::optional<DatabaseObservation> database_observation{};
    std::optional<users::CapacityStatus> user_capacity_status{};
    std::uint64_t user_limit_revision{};
    std::optional<std::int64_t> observed_unix_ms{};
    std::optional<std::chrono::steady_clock::time_point> observed_at{};
    std::optional<chat::EffectiveSettings> chat_settings{};
    std::optional<std::uint64_t> observed_uptime_ms{};
    std::string instance_id{};
    PolicyRefreshObservation account_refresh{};
    std::optional<adcs::Keyprint> adcs_keyprint{};
    std::string pinned_adcs_url{};
};
// An opaque observation identifier allocated once per hub run.
[[nodiscard]] std::string make_status_instance_id();
// Fixed read-only summary of counters already stored on Snapshot. Decimal
// strings keep the full uint64 range. No SQL, secrets, names or derived rates.
[[nodiscard]] std::string dashboard_json(const Snapshot& value);
// Ready-session directory. Decimal session ids. No CID, address, account or profile.
[[nodiscard]] std::string users_json(const users::PresenceDirectory& directory, std::string_view moderation_instance = {});
[[nodiscard]] std::string share_limits_json(const users::ShareLimits& limits);
[[nodiscard]] std::string user_capacity_json(const users::UserCapacity& capacity);
[[nodiscard]] std::string user_capacity_overrides_json(const users::UserCapacity& capacity);
[[nodiscard]] std::string user_capacity_configuration_json(const users::UserCapacity& capacity);
[[nodiscard]] std::string user_capacity_status_json(const users::CapacityStatus& status);
using StatusProvider = std::function<Snapshot()>;
using FailureHandler = std::function<void()>;
using AccountHandler = std::function<std::string(const Request&)>;
using UsersProvider = std::function<users::PresenceDirectory()>;
inline constexpr std::string_view hub_name_path = "/api/v1/hub/name";
inline constexpr std::string_view stage4_hub_name_path = "/api/v1/stage4/hub/name";
inline constexpr std::string_view hub_profile_path = "/api/v1/hub/profile";
inline constexpr std::string_view stage4_hub_profile_path = "/api/v1/stage4/hub/profile";
inline constexpr std::string_view stage4_hub_language_path = "/api/v1/stage4/hub/language";
inline constexpr std::string_view stage4_hub_welcome_path = "/api/v1/stage4/hub/welcome";
inline constexpr std::string_view stage4_hub_messages_path = "/api/v1/stage4/hub/messages";
inline constexpr std::string_view hub_share_limits_path = "/api/v1/hub/share-limits";
inline constexpr std::string_view stage4_hub_share_limits_path = "/api/v1/stage4/hub/share-limits";
inline constexpr std::string_view hub_user_limits_path = "/api/v1/hub/user-limits";
inline constexpr std::string_view stage4_hub_user_limits_path = "/api/v1/stage4/hub/user-limits";
inline constexpr std::string_view hublist_path = "/api/v1/hublist";
inline constexpr std::string_view hublist_entry_path = "/api/v1/hublist/entry";
inline constexpr std::string_view hublist_limit_path = "/api/v1/hublist/limit";
inline constexpr std::string_view stage4_hublist_path = "/api/v1/stage4/hublist";
inline constexpr std::string_view stage4_hublist_status_path = "/api/v1/stage4/hublist/status";
inline constexpr std::string_view stage4_hublist_entry_path = "/api/v1/stage4/hublist/entry";
inline constexpr std::string_view stage4_hublist_limit_path = "/api/v1/stage4/hublist/limit";

struct TlsReload {
    std::string hostname;
    std::string certificate_chain;
    std::string private_key;
    std::function<bool()> apply;
};

// Call start() once. The destructor joins the worker and retires its socket.
// An empty failure callback enables automatic worker recovery. A standalone
// service may supply a callback to receive terminal worker failures instead.
// Callbacks and their dependencies must outlive the worker, and callback work
// must be bounded and thread safe.
class Server final {
public:
    Server(logging::Logger& logger, Options options, StatusProvider status, FailureHandler failure,
        AccountHandler accounts = {}, UsersProvider users = {}, TlsReload tls_reload = {},
        AccountHandler live_kick = {}, std::string moderation_instance = {}, AccountHandler hub_profile = {},
        AccountHandler hublist = {}, std::stop_token shutdown = {});
    ~Server();
    Server(const Server&) = delete;
    Server& operator=(const Server&) = delete;
    void start();
    [[nodiscard]] bool failed() const noexcept;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
} // namespace dc24h::api
