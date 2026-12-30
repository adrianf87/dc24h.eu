#include "internal.hpp"
#include "dc24h/admin/moderation_worker.hpp"

namespace dc24h::main_detail {

int serve_hub(dc24h::configuration::Settings& current, std::optional<HubRestart>& restart,
    const std::optional<RestartAudit>& starting, bool& startup_reached,
    dc24h::core::ShutdownController& shutdown, int argc, char* argv[]) {
    const auto signal_result = [&] { return shutdown.signal() < 0 ? EXIT_FAILURE : EXIT_SUCCESS; };
    auto settings = current;
    shutdown.phase("Logger");
    dc24h::logging::Logger logger(dc24h::configuration::logging_options(settings));
    using dc24h::logging::JsonCategory;
    std::stop_source hub_stop;
    const auto stopping = hub_stop.get_token();
    const auto stop_hub = [&] {
        shutdown.begin_shutdown();
        hub_stop.request_stop();
    };
    std::atomic_flag failure_reported;
    const auto failed = [&](std::string_view cause) noexcept {
        if (failure_reported.test_and_set()) { return; }
        report_fatal_error(settings.logging.language, "Hub failure: ", cause);
        if (!logger.uses_stderr()) { logger.error(cause); }
        logger.event_json(JsonCategory::hub, "hub_failed");
    };
    const std::stop_callback on_termination(shutdown.termination(), [&] {
        const auto received = shutdown.signal();
        if (received > 0) {
            logger.event_json(JsonCategory::hub, "shutdown_requested", {{"signal", received == SIGINT ? "SIGINT" : "SIGTERM"}});
        }
        stop_hub();
        if (received < 0) { failed("Termination signal waiter failed"); }
        else { logger.info(received == SIGINT ? "Received SIGINT; requesting stop" : "Received SIGTERM; requesting stop"); }
    });
    const auto stopped = [&](int result) {
        logger.event_json(JsonCategory::hub, "hub_stopped", {{"outcome", result == EXIT_SUCCESS ? "completed" : "failed"}});
        shutdown.phase("Logger");
        return result;
    };
    try {
        if (stopping.stop_requested()) { return stopped(signal_result()); }
        shutdown.phase("hub configuration");
        logger.info(std::string("Starting dc24h.eu ") + std::string(dc24h::release_name) +
                    " (" + std::string(dc24h::version) + ")");
        const auto hub_profile = std::make_shared<dc24h::configuration::HubProfile>(settings);
        const auto session_capacity = settings.network.users.bounded_by(settings.network.max_connections).max_sessions;
        const auto user_capacity = std::min(session_capacity, hub_profile->get()->user_capacity->global.value());
        logger.event_json(JsonCategory::hub, "hub_starting", {
            {"version", dc24h::version}, {"adc_listeners", settings.network.listeners.size()},
            {"adcs_listeners", settings.network.tls_listeners.size()}, {"max_connections", settings.network.max_connections},
            {"max_sessions", session_capacity}, {"max_users", user_capacity},
        });
        logger.info("Startup settings: adc_listeners=" + std::to_string(settings.network.listeners.size()) +
                " adcs_listeners=" + std::to_string(settings.network.tls_listeners.size()) +
                " max_connections=" + std::to_string(settings.network.max_connections) +
                " max_sessions=" + std::to_string(session_capacity) +
                " max_users=" + std::to_string(user_capacity) +
                " idle_timeout_seconds=" + std::to_string(settings.network.idle_timeout.count()) +
                " connection_logging=" + (settings.logging.connections ? "on" : "off") +
                " max_per_ip=" + std::to_string(settings.network.security.max_connections_per_ip) +
                " accepts_per_minute=" + std::to_string(settings.network.security.max_accepts_per_minute) +
                " accept_attempts_per_second=" + std::to_string(settings.network.security.accept_attempts.rate) +
                " tls_starts_per_second=" + std::to_string(settings.network.security.tls_starts.rate) +
                " frames_per_second=" + std::to_string(settings.network.security.max_frames_per_second) +
                " input_bytes_per_second=" + std::to_string(settings.network.security.input_per_connection.rate) +
                " ip_input_bytes_per_second=" + std::to_string(settings.network.security.input_per_ip.rate) +
                " parser_work_per_second=" + std::to_string(settings.network.security.parser_work.rate) +
                " max_invalid_frames=" + std::to_string(settings.network.security.max_invalid_frames) +
                " max_pending_logins=" + std::to_string(settings.network.security.max_pending_logins) +
                " max_pending_per_ip=" + std::to_string(settings.network.security.max_pending_per_ip) +
                " max_tls_handshakes=" + std::to_string(settings.network.security.max_tls_handshakes) +
                " max_tls_handshakes_per_ip=" + std::to_string(settings.network.security.max_tls_handshakes_per_ip) +
                " max_login_bytes=" + std::to_string(settings.network.security.max_login_bytes) +
                " max_login_frames=" + std::to_string(settings.network.security.max_login_frames) +
                " max_identity_checks_per_minute=" + std::to_string(settings.network.security.max_identity_checks_per_minute) +
                " max_identity_checks_per_second=" + std::to_string(settings.network.security.max_identity_checks_per_second) +
                " tls_handshake_timeout_seconds=" + std::to_string(settings.network.security.tls_handshake_timeout.count()) +
                " partial_frame_timeout_seconds=" + std::to_string(settings.network.security.partial_frame_timeout.count()) +
                " discard_timeout_seconds=" + std::to_string(settings.network.security.discard_timeout.count()) +
                " login_timeout_seconds=" + std::to_string(settings.network.security.login_timeout.count()) +
                " output_timeout_seconds=" + std::to_string(settings.network.security.output_timeout.count()) +
                " close_timeout_seconds=" + std::to_string(settings.network.security.close_timeout.count()));
        const bool database_enabled = settings.database.enabled;
        DatabaseReachability database_reachability;
        auto database_options = settings.database;
        database_options.shutdown = stopping;
        std::shared_ptr<const dc24h::accounts::AdcAuthenticationDirectory> initial_accounts;
        if (stopping.stop_requested()) { return stopped(signal_result()); }
        if (database_enabled) {
            shutdown.phase("MariaDB startup");
            dc24h::database::Connection database(database_options);
            database.ping();
            database_reachability.publish(true);
            logger.info("Database connected");
            logger.event_json(JsonCategory::hub, "database_connected");
            settings.network.bans=dc24h::bans::Repository(database).load(dc24h::bans::Directory::now());
            logger.info("Ban policy loaded");
            if (settings.authentication.enabled && !stopping.stop_requested()) {
                const auto key = dc24h::accounts::AdcSecretKey::load(settings.authentication.key_file);
                initial_accounts = dc24h::accounts::AdcAuthenticationDirectory::load(database, key,
                    settings.authentication.max_accounts, settings.authentication.require_tls);
                settings.network.authentication = initial_accounts;
                logger.info("ADC account authentication enabled");
                logger.event_json(JsonCategory::hub, "account_authentication_enabled");
            }
        }
        if (stopping.stop_requested()) { return stopped(signal_result()); }
        shutdown.phase("Network initialization");
        // Capture owning startup policy before Options moves its strings.
        const auto public_settings = dc24h::configuration::public_settings(settings);
        const auto transfer_settings = settings.network.transfers;
        dc24h::api::TlsReload tls_reload;
        if (!settings.network.tls_listeners.empty() && !settings.network.tls_reload_hostname.empty()) {
            tls_reload.hostname = settings.network.tls_reload_hostname;
            tls_reload.certificate_chain = settings.network.tls_certificate;
            tls_reload.private_key = settings.network.tls_private_key;
        }
        const auto moderation_roles=settings.network.roles;
        const auto hublist = std::make_shared<dc24h::configuration::Hublist>(settings);
        settings.network.current_hub_profile = [hub_profile] { return hub_profile->get(); };
        settings.network.current_hublist = [hublist] { return hublist->get(); };
        const auto hub_state = settings.api.token_file.empty() ? std::filesystem::path("/var/lib/dc24h-stage3") :
            std::filesystem::path(settings.api.token_file).parent_path();
        settings.network.maxmind_directory = (hub_state / "maxminddb").string();
        auto initial_bans=settings.network.bans;
        auto moderation=database_enabled?std::make_shared<dc24h::admin::LiveModeration>():nullptr;
        settings.network.moderation=moderation;
        const auto hub_commands = database_enabled && settings.authentication.enabled
            ? std::make_shared<dc24h::admin::LiveHubCommands>() : nullptr;
        settings.network.hub_commands = hub_commands;
        auto live_settings = std::make_shared<const dc24h::network::LiveSettings>(
            settings.network.idle_timeout, settings.network.chat);
        if (hub_commands) { settings.network.current_live_settings = [&] { return std::atomic_load(&live_settings); }; }
        dc24h::network::TcpServer network(logger, std::move(settings.network));
        dc24h::core::Server server(logger, &network);
        const std::stop_callback stop_core(stopping, [&] { server.request_stop(); });
        std::unique_ptr<dc24h::hublist::Registrar> registrar;
        const auto started = std::chrono::steady_clock::now();
        std::unique_ptr<dc24h::api::Server> api;
        std::jthread ban_thread;
        std::jthread account_thread;
        std::jthread moderation_thread;
        std::jthread hub_commands_thread;
        const auto begin_drain = [&] {
            stop_hub();
            if (registrar) { registrar->request_stop(); }
            shutdown.phase("Network drain");
        };
        const auto join_workers = [&] {
            stop_hub();
            if (registrar) { registrar->request_stop(); }
            // The reactor can no longer publish a moderation outcome.
            moderation_thread.request_stop();
            shutdown.phase("API worker");
            api.reset();
            shutdown.phase("hub commands worker");
            if (hub_commands_thread.joinable()) { hub_commands_thread.join(); }
            shutdown.phase("moderation worker");
            if (moderation_thread.joinable()) { moderation_thread.join(); }
            shutdown.phase("ban refresh worker");
            if (ban_thread.joinable()) { ban_thread.join(); }
            shutdown.phase("account refresh worker");
            if (account_thread.joinable()) { account_thread.join(); }
            shutdown.phase("hublist registration worker");
            registrar.reset();
        };
        struct JoinWorkers {
            const decltype(join_workers)& join;
            bool joined{};
            void finish() {
                if (!joined) { joined = true; join(); }
            }
            ~JoinWorkers() { finish(); }
        } workers{join_workers};
        if (hub_commands || hublist->editable() || hublist->get()->registers()) {
            registrar = std::make_unique<dc24h::hublist::Registrar>([hublist] { return hublist->get(); },
                [hub_profile] { return hub_profile->get(); },
                [&](const auto& registration) { return network.hublist_statistics(registration); },
                [&] { return network.listeners_ready(); }, [&](std::size_t attempt, std::string_view outcome) {
                    logger.event_json(dc24h::logging::JsonCategory::hub, "hublist_registration", {
                        {"attempt", attempt}, {"outcome", outcome},
                    });
                });
        }
        if (!tls_reload.hostname.empty()) { tls_reload.apply = [&network] { return network.reload_tls(); }; }
        // Keep the serving hub's historical read-only API by default.
        // Stage IV private password verification is enabled only after a
        // separately reviewed OWNER activation + hub restart.
        const char* stage4_private_ack = std::getenv("DC24H_STAGE4_PRIVATE_AUTH_ACK");
        const bool stage4_private_auth = stage4_private_ack &&
            std::string_view(stage4_private_ack) == "OWNER_WEBADMIN_PUBLIC_ACTIVATION_GO";
        if (settings.api.enabled && !stopping.stop_requested()) {
            shutdown.phase("API startup");
            api = make_api(logger, settings, database_options, database_enabled, stage4_private_auth,
                network, server, stopping, started, hub_profile, hublist, registrar,
                transfer_settings, public_settings, database_reachability, tls_reload);
            api->start();
        }

        shutdown.phase("worker startup");
        // Sample MariaDB reachability on the existing SQL worker.
        if(database_enabled && !stopping.stop_requested()){
            ban_thread = start_ban_refresh(logger, network, database_options, database_reachability, initial_bans, stopping);
        }
        if (initial_accounts && !stopping.stop_requested()) {
            account_thread = start_account_refresh(logger, network, database_options, std::move(initial_accounts), stopping);
        }
        // The SQL worker owns credential revalidation and durable writes.
        // A kick is only applied after its intent has committed. A crash or
        // lost acknowledgement leaves a started audit record for review.
        if(moderation && !stopping.stop_requested()){
            moderation_thread = dc24h::admin::start_moderation(database_options, moderation, moderation_roles,
                [&](std::string_view message) noexcept { logger.warning(message); });
        }
        if ((hub_commands || starting) && !stopping.stop_requested()) {
            hub_commands_thread = start_hub_commands(logger, network, settings, current, database_options,
                hub_commands, hub_profile, hublist, live_settings, starting, startup_reached, restart, stopping, argc, argv);
        }
        shutdown.phase("Network/TLS startup and reactor");
        server.run(begin_drain);
        workers.finish();
        const auto result = signal_result();
        if (restart) {
            if (network.restart_requested() && shutdown.signal() == 0 && result == EXIT_SUCCESS) {
                logger.info("Restarting hub");
                logger.event_json(JsonCategory::hub, "hub_restarting", {{"audit_id", restart->audit.event}});
            } else {
                shutdown.phase("restart audit");
                finish_restart(restart->audit, false, &logger);
                restart.reset();
            }
        }
        return stopped(result);
    } catch (const std::exception& error) {
        stop_hub();
        const bool interrupted = shutdown.signal() > 0;
        if (!interrupted) {
            try { failed(safe_error(error)); }
            catch (...) { failed(unexpected_error); }
        }
        if (restart) {
            shutdown.phase("restart audit");
            finish_restart(restart->audit, false, &logger);
            restart.reset();
        }
        return stopped(interrupted ? EXIT_SUCCESS : EXIT_FAILURE);
    }
}

} // namespace dc24h::main_detail
