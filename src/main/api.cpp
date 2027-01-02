#include "internal.hpp"

namespace dc24h::main_detail {

std::unique_ptr<dc24h::api::Server> make_api(dc24h::logging::Logger& logger,
    const dc24h::configuration::Settings& settings, const dc24h::database::Options& database_options,
    bool database_enabled, bool stage4_private_auth, dc24h::network::TcpServer& network,
    dc24h::core::Server& server, const std::stop_token& stopping,
    const std::chrono::steady_clock::time_point& started,
    const std::shared_ptr<dc24h::configuration::HubProfile>& hub_profile,
    const std::shared_ptr<dc24h::configuration::Hublist>& hublist,
    const std::unique_ptr<dc24h::hublist::Registrar>& registrar,
    const dc24h::transfers::SecuritySettings& transfer_settings,
    const dc24h::api::ConfigurationSnapshot& public_settings,
    const DatabaseStatus& database_status, dc24h::api::TlsReload& tls_reload) {
    std::string moderation_instance;
    dc24h::api::AccountHandler live_kick;
    const dc24h::api::LiveHubCall live = [&network](auto action) { return network.run_moderation(std::move(action)); };
    if(database_enabled){
        moderation_instance = settings.network.moderation
            ? settings.network.moderation->instance() : dc24h::admin::make_moderation_instance();
        live_kick=dc24h::api::stage4_kick_handler(database_options,moderation_instance, live,
            [&network] { return network.statistics().ban_refresh.degraded; });
    }
    return std::make_unique<dc24h::api::Server>(logger, settings.api,
        [&network, &hub_profile, &hublist, &stopping, &server, &started, database_enabled, &settings,
             &transfer_settings, &public_settings, &database_status,
             instance_id = dc24h::api::make_status_instance_id()] {
        const auto process = dc24h::monitoring::read_process();
        const auto stats = network.statistics();
        const auto profile = hub_profile->get();
        const auto database = database_status.read();
        const auto keyprint = network.tls_keyprint();
        auto pinned_url = keyprint ? dc24h::hublist::pinned_adcs_url(hublist->get()->address, *keyprint) : std::string{};
        std::optional<std::uint64_t> observed_uptime_ms;
        if (stats.observed_at && *stats.observed_at >= started) {
            observed_uptime_ms = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                *stats.observed_at - started).count());
        }
        return dc24h::api::Snapshot{
            !stopping.stop_requested() && server.state() == dc24h::core::State::running,
            static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::steady_clock::now() - started).count()),
            stats.active, stats.accepted, stats.adc_frames, stats.adcs_handshakes,
            stats.security_rejected, stats.security_closed, database_enabled,
            stats.rejected, stats.closed, stats.received_bytes, stats.sent_bytes,
            stats.peak_connections, stats.online_users, stats.peak_online_users, stats.successful_logins, stats.chat, stats.search, settings.network.search, stats.transfers, transfer_settings, public_settings, stats.kick, stats.mute,
            process.available, process.cpu_user_ms, process.cpu_system_ms, 0, 0, process.rss_bytes,
            stats.sessions_accepted, stats.sessions_negotiating, stats.sessions_identified,
            stats.sessions_ready, stats.sessions_closing, stats.sessions_closed,
            stats.sessions_created, stats.sessions_completed,
            stats.login_samples, stats.login_last_ms, stats.login_max_ms,
            stats.reactor_samples, stats.reactor_last_ms, stats.reactor_max_ms,
            stats.accepting,stats.ban_refresh,profile->name,hub_profile->editable(),
            profile->description,profile->topic,hub_profile->profile_editable(),
            profile->bot_nickname,profile->bot_description,profile->share_limits,profile->user_capacity,
            profile->send_user_info(), stats.listeners_started, stats.accept_cooldown,
            stats.connection_capacity_available, stats.accept_pauses, stats.transport_security,
            database.database, stats.user_capacity_status,
            profile->user_limit_revision, stats.observed_unix_ms, stats.observed_at, stats.chat_settings, observed_uptime_ms,
            instance_id, database.account_refresh, keyprint, std::move(pinned_url)};
    }, dc24h::api::FailureHandler{},
    database_enabled && stage4_private_auth
        ? dc24h::api::public_account_access_handler(database_options)
        : dc24h::api::AccountHandler{},
    [&network] { return network.presence(); }, std::move(tls_reload),
    std::move(live_kick),std::move(moderation_instance),
    dc24h::api::hub_profile_handler(hub_profile, database_options, live),
    dc24h::api::hublist_handler(hublist, database_options,
        [&registrar] { return registrar ? registrar->status() : nullptr; }), stopping);
}

} // namespace dc24h::main_detail
