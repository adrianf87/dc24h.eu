#include "hub.hpp"
#include "deadlines.hpp"
#include "dc24h/api/server.hpp"
#include "../../network/client_queue.hpp"
#include "../../network/connection_diagnostics.hpp"
#include "../../network/endpoint.hpp"
#include "../../network/maxmind_location.hpp"
#include "../../operations/stage4/maxminddb.hpp"
#ifdef DC24H_WINDOWS_DATABASE
#include "owner_commands.hpp"
#include "policy.hpp"
#include "private_pipe.hpp"
#include "stage4_live_routes.hpp"
#include "stage4_pipe.hpp"
#include "dc24h/admin/moderation_worker.hpp"
#include "dc24h/api/accounts.hpp"
#include "dc24h/api/http.hpp"
#include <openssl/rand.h>
#endif
#include "dc24h/platform/inet.hpp"
#include "dc24h/platform/windows.hpp"
#include "dc24h/adcs/tls.hpp"
#include "dc24h/hublist/registration.hpp"

#include <openssl/crypto.h>
#include <psapi.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <condition_variable>
#include <map>
#include <new>
#include <utility>

namespace dc24h::windows {
namespace {
using namespace std::chrono_literals;
using Clock = security::Clock;
using Id = adc::LoginHub::Id;
using Io = adcs::IoStatus;
using Event = logging::ConnectionEvent;
using Cause = users::CloseCause;
using PeerDeadlines = std::multimap<Clock::time_point, Id>;

#include "network_tcp_peers.inc"

class Reactor {
    using Peers = std::map<Id, Peer>;
    const Settings& settings;
    const security::Limits& limits;
    logging::Logger& logger;
    Handle port{CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 1)};
    std::shared_ptr<const adcs::Context> context;
    std::vector<Listener> listeners;
    std::size_t next_listener{};
    Clock::time_point accept_cooldown{};
    users::CapacityAdmission admission_capacity;
    network::MaxMindLocation maxmind;
    std::shared_ptr<admin::LiveHubCommands> owner_commands;
    std::shared_ptr<const hub::Profile> active_profile;
    network::ClientQueue modified;
    PeerDeadlines deadlines;
    Peers peers;
    adc::LoginHub hub;
    std::shared_ptr<const hublist::Settings> active_hublist;
    std::shared_ptr<const network::LiveSettings> active_preferences;
    std::chrono::seconds idle_timeout;
    security::PeerLimiter limiter;
    security::TokenBucket attempts, starts, work;
    users::SessionIds session_ids;
    Totals counts;
    bans::RefreshStatistics ban_refresh;
    std::optional<api::DatabaseObservation> database_observation;
    api::PolicyRefreshObservation account_refresh;
    bool draining{};
    bool accept_rate_paused{};
    std::optional<Clock::time_point> shutdown_started;
    const std::size_t connection_limit;
    std::uint64_t published_presence{};
    std::optional<std::pair<Clock::time_point, std::uint64_t>> previous_cpu;
    Clock::time_point started{Clock::now()};
public:
    Reactor(const Settings& s, logging::Logger& sink, std::stop_token stop)
        : settings(s), limits(s.limits), logger(sink), maxmind(s.maxmind_directory),
          owner_commands(s.database.enabled && s.login.authentication ? std::make_shared<admin::LiveHubCommands>() : nullptr),
          active_profile(s.editable_profile ? s.editable_profile->get() : std::make_shared<const hub::Profile>(s.login.hub_profile)),
          hub(with_location(s.login, maxmind, owner_commands, *active_profile), &sink,
              [this](users::SessionId id) noexcept { mark_modified(id.value()); }),
          active_hublist(s.editable_hublist ? s.editable_hublist->get() : s.login.hublist),
          idle_timeout(s.idle_timeout),
          limiter(limits, std::min(s.login.connections, hub.sessions().capacity())),
          attempts(limits.accept_attempts), starts(limits.tls_starts), work(limits.parser_work),
          connection_limit(std::min(s.login.connections, hub.sessions().capacity())) {
        if (!port) { throw std::runtime_error("Cannot create IOCP"); }
        if (s.adc_listeners.empty() && s.adcs_listeners.empty()) {
            throw std::invalid_argument("Configure at least one ADC or ADCS listener");
        }
        if (!s.adcs_listeners.empty()) {
            context = std::make_shared<const adcs::Context>(s.certificate, s.private_key, s.tls_reload_hostname, stop);
        }
        for (const auto& endpoint : s.adc_listeners) { listeners.push_back({listen_on(endpoint, false, logger), false}); }
        for (const auto& endpoint : s.adcs_listeners) { listeners.push_back({listen_on(endpoint, true, logger), true}); }
    }

    ~Reactor() {
        // A cancelled operation can still deliver a completion. Keep all buffers
        // and OVERLAPPED records alive until Windows has returned ownership.
        for (auto it = peers.begin(); it != peers.end();) {
            const auto entry = it++;
            clear_schedule(entry->second);
            entry->second.socket.close();
            reap_closed(entry);
        }
        while (!peers.empty()) { complete(INFINITE); }
    }

    std::optional<RestartRequest> serve(std::stop_token outer_stop, const std::function<void()>& ready,
        const ReadSettings& read_settings) {
        std::stop_source lifecycle;
        const std::stop_callback stop_cycle(outer_stop, [&] { lifecycle.request_stop(); });
        const auto stop = lifecycle.get_token();
#ifdef DC24H_WINDOWS_DATABASE
        PolicyUpdates changes(settings, logger);
        std::jthread moderation;
        if (settings.login.moderation) {
            moderation = admin::start_moderation(settings.database, settings.login.moderation, settings.login.roles,
                [&](std::string_view message) noexcept { logger.warning(message); });
        }
        apply_policy_updates(changes);
#endif
        stage4::maxmind::Databases geoip(settings.maxmind_directory);
        Status status;
        status.instance_id = api::make_status_instance_id();
        status.profile = settings.editable_profile;
        if (!settings.gateway_token.empty()) {
            status.maxmind_status = [&] { return geoip.metadata_status().dump(); };
        }
        if (std::atomic_load(&context)) {
            status.reload_tls = [&] {
                auto next = std::make_shared<const adcs::Context>(settings.certificate, settings.private_key,
                    settings.tls_reload_hostname, stop);
                if (stop.stop_requested()) { return false; }
                std::atomic_store(&context, std::move(next));
                return true;
            };
        }
        publish(status);
        std::unique_ptr<hublist::Registrar> registrar;
        if ((settings.editable_hublist && settings.editable_hublist->editable()) || (active_hublist && active_hublist->registers())) {
            registrar = std::make_unique<hublist::Registrar>([this, initial = active_hublist] {
                    return settings.editable_hublist ? settings.editable_hublist->get() : initial;
                }, [this, initial = active_profile] {
                    return settings.editable_profile ? settings.editable_profile->get() : initial;
                }, [&](const auto& requested) {
                    std::lock_guard lock(status.mutex);
                    return requested == status.sampled_hublist ? std::optional{status.hublist_statistics} : std::nullopt;
                }, [&] {
                    std::lock_guard lock(status.mutex);
                    return status.ready && !stop.stop_requested();
                }, [&](std::size_t attempt, std::string_view outcome) {
                    logger.event_json(logging::JsonCategory::hub, "hublist_registration", {
                        {"attempt", attempt}, {"outcome", outcome},
                    });
                });
        }
#ifdef DC24H_WINDOWS_DATABASE
        LiveModerationCall live_kick;
        std::jthread live_api;
        // On reactor failure, wake an outstanding moderation handoff before
        // joining its pipe worker, which is waiting on the hub lifecycle.
        struct StopLiveRequests {
            std::stop_source& lifecycle;
            ~StopLiveRequests() { lifecycle.request_stop(); }
        } stop_live_requests{lifecycle};
        if (!settings.live_token.empty()) {
            status.moderation_instance = settings.login.moderation
                ? settings.login.moderation->instance() : admin::make_moderation_instance();
            live_api = start_stage4_live_api(settings.live_token, live_principals(),
                live_handler(registrar.get(), live_kick, status, stop));
        }
        OwnerCommandUpdates owner_updates;
        auto owner_worker = start_owner_commands(settings, owner_commands, read_settings, owner_updates, logger, stop);
#else
        (void)read_settings;
#endif
        auto api = start_api(settings.api_token, status);
        auto gateway = start_gateway_monitoring(settings.gateway_token, status);
        auto remote = start_remote_monitoring(settings.remote_token, status);
        ready();
        logger.info("Core running");
        for (const auto& listener : listeners) {
            const auto address = local_endpoint(listener.socket.value);
            if (!address.empty()) { network::log_listener_ready(logger, address, listener.secure); }
        }
        logger.event_json(logging::JsonCategory::hub, "hub_ready");
        auto next_status = started;
        while (!stop.stop_requested()) {
            const auto iteration_started = Clock::now();
#ifdef DC24H_WINDOWS_DATABASE
            if (hub.poll_hub_commands()) { break; }
#endif
            update_live_settings();
#ifdef DC24H_WINDOWS_DATABASE
            apply_policy_updates(changes);
            hub.expire_ip_exceptions();
            hub.poll_moderation();
            live_kick.apply(hub, stop);
            if (auto preferences = std::atomic_load(&owner_updates.preferences); preferences && preferences != active_preferences) {
                hub.update_chat(preferences->chat_policy, preferences->welcome, preferences->motd);
                set_idle_timeout(preferences->idle_timeout);
                active_preferences = std::move(preferences);
            }
#endif
            hub.poll_command_bot();
            hub.poll_message_actions(iteration_started);
            const auto tls = std::atomic_load(&context);
            if (accept_cooldown != Clock::time_point{} && Clock::now() >= accept_cooldown) {
                accept_cooldown = {};
                admission_capacity.paused.reset();
                logger.event_json(logging::JsonCategory::hub, "listeners_resumed");
            }
            int remaining_accepts = 64;
            for (std::size_t count = 0; count < listeners.size() && remaining_accepts > 0; ++count) {
                const auto& listener = listeners[(next_listener + count) % listeners.size()];
                accept_clients(listener.socket.value, listener.secure ? tls.get() : nullptr, remaining_accepts);
            }
            next_listener = (next_listener + 1) % listeners.size();
            const auto now = Clock::now();
            const bool rate_limited = !attempts.available(now);
            if (rate_limited && !accept_rate_paused) {
                ++counts.transport.accept_rate_pauses;
                ++counts.accept_pauses;
            }
            accept_rate_paused = rate_limited;
            hub.expire_searches(now);
            advance_peers();
            counts.reactor_last_ms = static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - iteration_started).count());
            counts.reactor_max_ms = std::max(counts.reactor_max_ms, counts.reactor_last_ms);
            ++counts.reactor_samples;
            if (now >= next_status) {
                limiter.expire_history(now);
                publish(status);
                next_status = now + 100ms;
            }
            // Bound accept/deadline/SCM latency even when no read completes.
            for (int i = 0; i < 64 && complete(i ? 0 : completion_wait()); ++i) {}
        }
        {
            std::lock_guard lock(status.mutex);
            status.ready = false;
        }
        lifecycle.request_stop();
#ifdef DC24H_WINDOWS_DATABASE
        live_api.request_stop();
#endif
        draining = true;
        for (auto& listener : listeners) { listener.socket.close(); }
        const auto stopped = Clock::now();
        shutdown_started = stopped;
        for (auto& [id, peer] : peers) {
            if (peer.alive()) {
                hub.close(id, adc::CloseReason::shutdown, stopped);
                modified.push(peer.modified);
            }
        }
        const auto deadline = stopped + 2s;
        while (!peers.empty() && Clock::now() < deadline) {
            advance_peers();
            if (!peers.empty()) {
                for (int count = 0; count < 64 && complete(count ? 0 : completion_wait()); ++count) {}
            }
        }
        for (auto it = peers.begin(); it != peers.end();) {
            const auto entry = it++;
            if (entry->second.alive()) { disconnect(entry); }
        }
#ifdef DC24H_WINDOWS_DATABASE
        if (owner_worker.joinable()) { owner_worker.join(); }
        if (owner_updates.restart) { owner_updates.restart->fallback_preferences = active_preferences; }
        return std::move(owner_updates.restart);
#else
        return {};
#endif
    }

private:
#ifdef DC24H_WINDOWS_DATABASE
    void apply_policy_updates(PolicyUpdates& changes) {
        const auto snapshot = changes.apply(hub);
        ban_refresh = snapshot.bans;
        database_observation = snapshot.database_observation;
        account_refresh = snapshot.account_refresh;
    }
#endif

#include "network_peer_events.inc"

#include "network_schedule.inc"

#include "network_transport_io.inc"

#include "network_status_and_state.inc"
};
} // namespace

std::optional<RestartRequest> run(const Settings& settings, logging::Logger& logger, std::stop_token stop,
    const std::function<void()>& ready, const ReadSettings& read_settings) {
    return Reactor(settings, logger, stop).serve(stop, ready, read_settings);
}
} // namespace dc24h::windows
