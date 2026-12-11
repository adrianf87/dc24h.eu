#include <openssl/rand.h>
#include "dc24h/adcs/tls.hpp"
#include "dc24h/api/accounts.hpp"
#include "dc24h/api/webadmin.hpp"
#include "dc24h/admin/live_hub_commands.hpp"
#include "dc24h/accounts/adc_authentication.hpp"
#include "dc24h/configuration/configuration.hpp"
#include "dc24h/core/server.hpp"
#include "dc24h/core/shutdown_controller.hpp"
#include "dc24h/logging/logger.hpp"
#include "dc24h/monitoring/process.hpp"
#include "dc24h/network/tcp_server.hpp"
#include "dc24h/version.hpp"
#include "dc24h/bans/repository.hpp"
#include "dc24h/audit/repository.hpp"
#include "dc24h/security/moderation.hpp"
#include "dc24h/hublist/registration.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <filesystem>
#include <iostream>
#include <limits>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>

namespace {
using dc24h::i18n::Language;
constexpr auto unexpected_error = "Unexpected process error";

std::string safe_error(const std::exception& error) {
    const std::string_view message(error.what(), ::strnlen(error.what(), 256));
    if (dc24h::i18n::is_diagnostic(message)) { return std::string(message); }
    if (const auto* system = dynamic_cast<const std::system_error*>(&error)) {
        const auto operation = message.substr(0, message.find(": "));
        const auto code = system->code();
        if (code.category() == std::generic_category() || code.category() == std::system_category()) {
            std::string reason(dc24h::i18n::is_diagnostic(operation) ? operation : "Operating system failure");
            return reason + " (errno=" + std::to_string(code.value()) + ")";
        }
    }
    return unexpected_error;
}

void report_fatal_error(Language language, std::string_view prefix, std::string_view reason,
                        bool usage = false) noexcept {
    try {
        auto message = dc24h::i18n::translate(prefix, language) + dc24h::i18n::translate(reason, language);
        if (usage) { message += dc24h::i18n::translate(". Use dc24h --help.\n", language); }
        dc24h::logging::report_diagnostic(message);
    } catch (...) {
        dc24h::logging::report_diagnostic(language == Language::pl ? "Nieoczekiwany błąd procesu" : unexpected_error);
    }
}

void report_fatal_exception(Language language, std::string_view prefix, const std::exception& error,
                            bool usage = false) noexcept {
    try { report_fatal_error(language, prefix, safe_error(error), usage); }
    catch (...) { report_fatal_error(language, prefix, unexpected_error, usage); }
}

void read_ban_list_page(dc24h::database::Connection& connection, dc24h::admin::LiveJob& job, dc24h::bans::Timestamp now) {
    using namespace dc24h;
    const auto rows = bans::Repository(connection).list(job.ban_cursor, bans::Filter::all, now);
    std::string reply = job.ban_cursor == 0 ? "Ban list (all states)" : "Ban list (continued)";
    for (const auto& ban : rows) {
        reply.append("\n#").append(std::to_string(ban.id)).append(" ").append(bans::kind_key(ban.kind))
            .append(":").append(ban.subject).append(" (").append(bans::state_key(bans::state_at(ban, now)));
        if (const auto remaining = bans::seconds_left(ban, now); remaining && *remaining > 0) {
            reply.append(", ").append(std::to_string(*remaining)).append(" s left");
        }
        reply.append(") ").append(ban.reason);
    }
    if (rows.size() == bans::Repository::page_size) {
        job.ban_cursor = rows.back().id;
    } else {
        if (rows.empty() && job.ban_cursor == 0) { reply = "Ban list is empty."; }
        else { reply += "\nEnd of ban list."; }
        job.ban_cursor = 0;
    }
    job.reply = std::move(reply);
}

void apply_hub_environment(dc24h::configuration::Settings& settings) {
    if (const auto* hostname = std::getenv("DC24H_TLS_RELOAD_HOSTNAME")) {
        settings.network.tls_reload_hostname = hostname;
    }
    const auto* path = std::getenv("DC24H_CONNECTION_LOG");
    const auto* socket = std::getenv("DC24H_WEBADMIN_AUTH_SOCKET");
    const auto* token = std::getenv("DC24H_WEBADMIN_AUTH_TOKEN_FILE");
    if (path) { settings.logging.connection_json_path = path; }
    if (socket) { settings.webadmin_auth.socket_path = socket; }
    if (token) { settings.webadmin_auth.token_file = token; }
    settings.webadmin_auth.enabled = socket && token;
    if (path || socket || token) { dc24h::configuration::validate(settings); }
}

void verify_hub_files(const dc24h::configuration::Settings& settings, std::stop_token shutdown) {
    (void)dc24h::configuration::HubProfile(settings);
    (void)dc24h::configuration::Hublist(settings);
    if (settings.authentication.enabled) {
        (void)dc24h::accounts::AdcSecretKey::load(settings.authentication.key_file);
    }
    if (!settings.network.tls_listeners.empty()) {
        (void)dc24h::adcs::Context(settings.network.tls_certificate, settings.network.tls_private_key,
            settings.network.tls_reload_hostname, shutdown);
    }
}

struct RestartAudit {
    dc24h::database::Options database;
    std::uint64_t actor, event;
};

struct HubRestart {
    dc24h::configuration::Settings settings;
    RestartAudit audit;
};

void finish_restart(const RestartAudit& record, bool succeeded, dc24h::logging::Logger* logger = nullptr) {
    try {
        dc24h::database::Connection database(record.database);
        dc24h::audit::Repository(database).finish_service(record.event, record.actor, succeeded);
    } catch (...) {
        if (logger) { logger->warning("Hub restart audit outcome unavailable"); }
        else { dc24h::logging::report_diagnostic("Hub restart audit outcome unavailable", true); }
    }
}
}

int main(int argc, char* argv[]) try {
    // A TLS write after a peer closes must fail locally, not kill the process.
    if (std::signal(SIGPIPE, SIG_IGN) == SIG_ERR) {
        report_fatal_error(Language::us, {}, "Cannot configure SIGPIPE handling");
        return EXIT_FAILURE;
    }
    dc24h::core::ShutdownController shutdown;
    const auto signal_result = [&] { return shutdown.signal() < 0 ? EXIT_FAILURE : EXIT_SUCCESS; };
    auto language = dc24h::configuration::argument_language(argc, argv);
    dc24h::configuration::CommandLine parsed;
    bool database_action = false;
    try {
        parsed = dc24h::configuration::parse_arguments(argc, argv);
        language = parsed.settings.logging.language;
        database_action = parsed.check_database || parsed.migrate_database || parsed.database_status ||
            !parsed.backup_database.empty() || !parsed.restore_database.empty();
        if (!database_action && !parsed.show_help && !parsed.show_version && !parsed.show_configuration) {
            apply_hub_environment(parsed.settings);
        }
    } catch (const std::exception& error) {
        if (shutdown.signal() != 0) { return signal_result(); }
        report_fatal_exception(language, "Invalid arguments: ", error, true);
        return 2;
    }
    if (shutdown.signal() != 0) { return signal_result(); }

    if (parsed.show_help) {
        std::cout << dc24h::i18n::help(language);
        return EXIT_SUCCESS;
    }
    if (parsed.show_version) {
        std::cout << "dc24h.eu " << dc24h::release_name << " (" << dc24h::version << ")\n";
        return EXIT_SUCCESS;
    }
    if (parsed.show_configuration) {
        std::cout << dc24h::api::configuration_json(dc24h::configuration::public_settings(parsed.settings)) << '\n';
        return EXIT_SUCCESS;
    }
    if (parsed.check_only) {
        try {
            shutdown.phase("configuration check");
            verify_hub_files(parsed.settings, shutdown.termination());
            std::cout << dc24h::i18n::translate("Configuration OK (network ports not bound; log file not opened)\n", language);
            return EXIT_SUCCESS;
        } catch (const std::exception& error) {
            report_fatal_exception(language, "Configuration check failed: ", error);
            return 2;
        }
    }

    if (database_action) {
        try {
            shutdown.phase("MariaDB command");
            auto options = parsed.settings.database;
            options.shutdown = shutdown.termination();
            options.deadline = std::chrono::steady_clock::now() + std::chrono::seconds(options.timeout);
            dc24h::database::Connection database(options);
            if (parsed.migrate_database) {
                const auto applied = dc24h::database::migrate(database);
                std::cout << dc24h::i18n::translate("Database migrations applied=", language) << applied << '\n';
            } else if (!parsed.backup_database.empty()) {
                const auto report = dc24h::database::backup(database, parsed.backup_database);
                std::cout << dc24h::i18n::translate("Database backup written bytes=", language) << report.bytes << '\n';
            } else if (!parsed.restore_database.empty()) {
                const auto report = dc24h::database::restore(database, parsed.restore_database);
                std::cout << dc24h::i18n::translate("Database backup restored rows=", language) << report.rows << '\n';
            } else if (parsed.database_status) {
                const auto status = dc24h::database::inspect_migrations(database);
                std::cout << dc24h::i18n::translate("Database schema version=", language) << status.current_version
                          << " latest=" << status.latest_version << " pending=" << status.pending
                          << " dirty=" << (status.dirty ? "yes" : "no") << '\n';
                return status.dirty ? EXIT_FAILURE : EXIT_SUCCESS;
            } else {
                database.ping();
                std::cout << dc24h::i18n::translate("Database connection OK\n", language);
            }
            return EXIT_SUCCESS;
        } catch (const std::exception& error) {
            report_fatal_exception(language, {}, error);
            return EXIT_FAILURE;
        }
    }

    const auto read_configuration = [&] {
        auto settings = dc24h::configuration::parse_arguments(argc, argv).settings;
        apply_hub_environment(settings);
        return settings;
    };
    const auto serve_hub = [&](dc24h::configuration::Settings& current, std::optional<HubRestart>& restart,
                               const std::optional<RestartAudit>& starting, bool& startup_reached) {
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
        std::atomic<bool> api_failed{false};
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
            std::atomic<bool> database_reachable{false};
            auto database_options = settings.database;
            database_options.shutdown = stopping;
            if (stopping.stop_requested()) { return stopped(signal_result()); }
            if (database_enabled) {
                shutdown.phase("MariaDB startup");
                dc24h::database::Connection database(database_options);
                database.ping();
                database_reachable.store(true);
                logger.info("Database connected");
                logger.event_json(JsonCategory::hub, "database_connected");
                settings.network.bans=dc24h::bans::Repository(database).load(dc24h::bans::Directory::now());
                logger.info("Ban policy loaded");
                if (settings.authentication.enabled && !stopping.stop_requested()) {
                    const auto key = dc24h::accounts::AdcSecretKey::load(settings.authentication.key_file);
                    settings.network.authentication = dc24h::accounts::AdcAuthenticationDirectory::load(database, key,
                        settings.authentication.max_accounts, settings.authentication.require_tls);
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
                    [&] { return network.listeners_ready(); }, &logger);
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
                std::string moderation_instance;
                dc24h::api::AccountHandler live_kick;
                if(database_enabled){
                    unsigned char random[16]{};
                    if(RAND_bytes(random,sizeof(random))!=1){throw std::runtime_error("Moderation instance generation failed");}
                    constexpr char hex[]="0123456789abcdef";
                    for(auto b:random){moderation_instance+=hex[b>>4];moderation_instance+=hex[b&15];}
                    live_kick=dc24h::api::stage4_kick_handler(database_options,moderation_instance,
                        [&](dc24h::admin::VerifiedKickActor actor,std::uint64_t target,std::string_view reason){
                            return network.request_kick(actor,target,reason);
                        });
                }
                struct CpuWindow {
                    bool have{false};
                    std::uint64_t cpu_ms{0};
                    std::chrono::steady_clock::time_point at{};
                };
                api = std::make_unique<dc24h::api::Server>(logger, settings.api,
                    [&, window = CpuWindow{}]() mutable {
                    const auto process = dc24h::monitoring::read_process();
                    std::uint64_t window_ms = 0;
                    std::uint64_t delta_ms = 0;
                    if (!process.available) {
                        window = {};
                    } else {
                        const auto now = std::chrono::steady_clock::now();
                        const auto total = process.cpu_user_ms >
                            std::numeric_limits<std::uint64_t>::max() - process.cpu_system_ms
                            ? std::numeric_limits<std::uint64_t>::max()
                            : process.cpu_user_ms + process.cpu_system_ms;
                        if (!window.have || now < window.at || total < window.cpu_ms) {
                            window = CpuWindow{true, total, now};
                        } else {
                            const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                                now - window.at).count();
                            if (elapsed > 0) {
                                window_ms = static_cast<std::uint64_t>(elapsed);
                                delta_ms = total - window.cpu_ms;
                                window.cpu_ms = total;
                                window.at = now;
                            }
                        }
                    }
                    const auto stats = network.statistics();
                    const auto profile = hub_profile->get();
                    return dc24h::api::Snapshot{
                        !stopping.stop_requested() && server.state() == dc24h::core::State::running,
                        static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                            std::chrono::steady_clock::now() - started).count()),
                        stats.active, stats.accepted, stats.adc_frames, stats.adcs_handshakes,
                        stats.security_rejected, stats.security_closed, database_enabled,
                        stats.rejected, stats.closed, stats.received_bytes, stats.sent_bytes,
                        stats.peak_connections, stats.online_users, stats.peak_online_users, stats.successful_logins, stats.chat, stats.search, settings.network.search, stats.transfers, transfer_settings, public_settings, stats.kick, stats.mute,
                        process.available, process.cpu_user_ms, process.cpu_system_ms, window_ms, delta_ms, process.rss_bytes,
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
                        database_enabled ? std::optional(database_reachable.load()) : std::nullopt};
                }, [&] { api_failed.store(true); stop_hub(); failed("Local API worker failed"); },
                database_enabled && stage4_private_auth
                    ? dc24h::api::public_account_access_handler(database_options)
                    : dc24h::api::AccountHandler{},
                [&] { return network.presence(); }, std::move(tls_reload),
                std::move(live_kick),std::move(moderation_instance),
                dc24h::api::hub_profile_handler(hub_profile,database_options),
                dc24h::api::hublist_handler(hublist, database_options,
                    [&] { return registrar ? registrar->status() : nullptr; }), stopping);
                api->start();
            }


            shutdown.phase("worker startup");
            // Sample MariaDB reachability on the existing SQL worker.
            if(database_enabled && !stopping.stop_requested()){
                ban_thread=std::jthread([&, previous=std::move(initial_bans), stop=stopping]() mutable {
                    bool degraded=false;
                    while (!stop.stop_requested()) {
                        bool reachable = false;
                        const auto refresh = [&] {
                            try {
                                dc24h::database::Connection reader(database_options);
                                reachable = true;
                                auto next = dc24h::bans::Repository(reader).load(dc24h::bans::Directory::now());
                                if (stop.stop_requested()) { return false; }
                                if (!previous || *next != *previous) {
                                    network.publish_bans(next);
                                    previous = std::move(next);
                                }
                                return true;
                            } catch (const dc24h::database::Error& error) {
                                if (error.kind() == dc24h::database::ErrorKind::connection) { reachable = false; }
                            } catch (...) {}
                            return false;
                        };
                        const bool refreshed = refresh();
                        if (stop.stop_requested()) { break; }
                        if (database_reachable.exchange(reachable) != reachable) {
                            if (reachable) {
                                logger.info("Database connection recovered");
                                logger.event_json(JsonCategory::hub, "database_recovered");
                            } else {
                                logger.warning("Database connection unavailable");
                                logger.event_json(JsonCategory::hub, "database_unavailable");
                            }
                        }
                        network.note_ban_refresh(refreshed);
                        if (degraded == refreshed) {
                            if (refreshed) {
                                logger.info("Ban policy refresh recovered");
                                logger.event_json(JsonCategory::hub, "ban_refresh_recovered");
                            } else {
                                logger.warning("Ban policy refresh unavailable; retaining last complete policy");
                                logger.event_json(JsonCategory::hub, "ban_refresh_unavailable");
                            }
                            degraded = !refreshed;
                        }
                        for(unsigned i=0;i<20&&!stop.stop_requested();++i){std::this_thread::sleep_for(std::chrono::milliseconds(100));}
                    }
                });
            }
            // The SQL worker owns credential revalidation and durable writes.
            // A kick is only applied after its intent has committed. A crash or
            // lost acknowledgement leaves a started audit record for review.
            if(moderation && !stopping.stop_requested()){
                moderation_thread=std::jthread([&](std::stop_token stop){
                    using namespace dc24h;
                    using admin::LiveState;using admin::LiveAction;
                    for(;;){
                        bool work=false;
                        for(const auto& job:moderation->snapshot()){
                            if(!job){continue;}
                            const auto state=job->state.load();
                            const bool abandoned_kick = state == LiveState::prepared && stop.stop_requested();
                            const bool finish_kick = state == LiveState::finish || abandoned_kick;
                            if(!finish_kick&&(state!=LiveState::queued||stopping.stop_requested())){continue;}
                            job->state.store(LiveState::working);
                            work=true;
                            try{
                                // Settle durable kick intents even after new work has been cancelled.
                                database::Connection connection(finish_kick ? settings.database : database_options);
                                audit::Repository audit(connection);
                                if(finish_kick){
                                    job->succeeded = !abandoned_kick && job->succeeded;
                                    audit.finish_kick(job->record_id,job->actor_account,job->succeeded);
                                    job->state.store(LiveState::complete);
                                    continue;
                                }
                                const auto id=accounts::AccountId::from_value(job->actor_account);
                                const auto actor=id?accounts::AccountRepository(connection).find_by_id(*id):std::nullopt;
                                if(!actor||actor->account.status()!=accounts::Status::active||actor->account.role()!=job->actor_role||
                                    connection.scalar("SELECT COUNT(*) FROM dc24h_account_adc_credentials WHERE account_id=?",
                                        {std::to_string(job->actor_account)})!="1"){
                                    job->succeeded=false;job->state.store(LiveState::complete);continue;
                                }
                                const auto now=bans::Directory::now();
                                if (job->action == LiveAction::banlist) {
                                    job->succeeded = security::allows(job->actor_role, security::Permission::ban_users, moderation_roles);
                                    if (job->succeeded) { read_ban_list_page(connection, *job, now); }
                                    job->state.store(LiveState::complete);
                                    continue;
                                }
                                if(job->action==LiveAction::kick){
                                    if(!security::actor_may(security::ModerationOperation::kick,job->actor_role,moderation_roles)){
                                        job->succeeded=false;job->state.store(LiveState::complete);continue;
                                    }
                                    job->record_id=audit.begin_kick(job->actor_account,job->target,now);
                                    job->state.store(LiveState::prepared);
                                    continue;
                                }
                                bans::Service service(connection);
                                if(job->action==LiveAction::ban){
                                    const auto expiry=job->duration?std::optional<bans::Timestamp>{bans::expires_after(now,job->duration)}:std::nullopt;
                                    job->record_id=service.create_authenticated(*actor,job->kind,job->subject,job->reason,expiry,now).id;
                                }else{
                                    const auto record=bans::Repository(connection).find(job->target);
                                    if(!record){job->succeeded=false;job->state.store(LiveState::complete);continue;}
                                    job->record_id=service.revoke_authenticated(*actor,*record,now).id;
                                }
                                job->succeeded=true;job->state.store(LiveState::complete);
                            }catch(const bans::Error& error){
                                if(error.kind()==bans::ErrorKind::forbidden||error.kind()==bans::ErrorKind::invalid_input||
                                    error.kind()==bans::ErrorKind::stale||error.kind()==bans::ErrorKind::not_found){
                                    job->succeeded=false;job->state.store(LiveState::complete);
                                }else{logger.warning("Moderation storage unavailable");job->state.store(LiveState::failed);}
                            }catch(...){
                                logger.warning("Moderation result not confirmed; inspect audit");
                                job->state.store(LiveState::failed);
                            }
                        }
                        // Take a fresh snapshot after a stop so a just-prepared
                        // intent is settled after the reactor has returned.
                        if(stop.stop_requested() && !work){break;}
                        if(!work){std::this_thread::sleep_for(std::chrono::milliseconds(50));}
                    }
                });
            }
            if ((hub_commands || starting) && !stopping.stop_requested()) {
                hub_commands_thread = std::jthread([&, stop=stopping] {
                    using namespace dc24h;
                    using admin::HubCommand;
                    if (starting) {
                        while (!network.listeners_started() && !stop.stop_requested()) {
                            std::this_thread::sleep_for(std::chrono::milliseconds(25));
                        }
                        if (!stop.stop_requested() && network.listeners_started()) {
                            startup_reached = true;
                            finish_restart(*starting, true, &logger);
                        }
                    }
                    if (!hub_commands) { return; }
                    while (auto job = hub_commands->wait(stop)) {
                        try {
                            database::Connection connection(database_options);
                            if (!api::active_hub_owner(connection, job->actor.account_id)) {
                                job->error = "This command requires an active Owner";
                            } else if (job->command == HubCommand::webadmin) {
                                job->reply = api::webadmin_reply(*job, connection, *hub_profile, *hublist, settings.webadmin_auth, stop);
                            } else if (job->command == HubCommand::hublist) {
                                job->reply = api::hublist_reply(*job, connection, *hublist);
                            } else if (job->command == HubCommand::sysinfo) {
                                job->reply = monitoring::system_information();
                            } else if (job->command == HubCommand::reload) {
                                auto candidate = read_configuration();
                                auto active = current;
                                active.motd_file = candidate.motd_file;
                                configuration::validate(active);
                                auto preferences = std::make_shared<const network::LiveSettings>(
                                    candidate.network.idle_timeout, candidate.network.chat);
                                job->reply = "Hub configuration reloaded";
                                configuration::reload_hub_files(candidate, *hub_profile, *hublist);
                                std::atomic_store(&live_settings, std::move(preferences));
                                // Keep the live settings if a later restart needs to fall back.
                                current.hub_profile = std::move(candidate.hub_profile);
                                current.hublist = std::move(candidate.hublist);
                                current.network.users.max_users = candidate.network.users.max_users;
                                current.network.users.max_users_by_rank = candidate.network.users.max_users_by_rank;
                                current.network.idle_timeout = candidate.network.idle_timeout;
                                current.network.chat.policy = candidate.network.chat.policy;
                                current.network.chat.welcome_enabled = candidate.network.chat.welcome_enabled;
                                current.network.chat.welcome_message = std::move(candidate.network.chat.welcome_message);
                                current.network.chat.motd = std::move(candidate.network.chat.motd);
                                current.motd_file = std::move(candidate.motd_file);
                                logger.info("Hub configuration reloaded");
                            } else if (job->command == HubCommand::restart) {
                                auto candidate = read_configuration();
                                verify_hub_files(candidate, stop);
                                if (candidate.database.enabled) {
                                    auto candidate_database = candidate.database;
                                    candidate_database.shutdown = stop;
                                    database::Connection(candidate_database).ping();
                                }
                                if (stop.stop_requested() || !api::active_hub_owner(connection, job->actor.account_id)) {
                                    job->error = "Hub restart refused";
                                } else {
                                    job->reply = "Hub restarting. Reconnect in a moment.";
                                    HubRestart request{std::move(candidate), {settings.database, job->actor.account_id.value(), 0}};
                                    request.audit.event = audit::Repository(connection).begin_service(
                                        "hub.restart", request.audit.actor, bans::Directory::now());
                                    restart.emplace(std::move(request));
                                    job->restart = true;
                                }
                            }
                        } catch (const configuration::ReloadRequiresRestart&) {
                            job->error = "Configuration file paths changed. Use !restart to apply them.";
                        } catch (const hublist::EntryLimitInUse&) {
                            job->error = "Remove hublist entries above the new limit first.";
                        } catch (const configuration::WriteOutcomeUnknown&) {
                            job->error = job->command == HubCommand::hublist ?
                                "Hublist save result unknown. Run !hublist before retrying." :
                                "WebAdmin save result unknown. Read the setting before retrying.";
                        } catch (const configuration::StaleReview&) {
                            job->error = job->command == HubCommand::hublist ?
                                "Hublist entry differs from the requested value. Run !hublist to check it." :
                                "WebAdmin setting changed during save. Read the setting before retrying.";
                        } catch (const std::exception& error) {
                            switch (job->command) {
                            case HubCommand::webadmin:
                                job->error = dynamic_cast<const std::invalid_argument*>(&error) ? "Invalid WebAdmin value" : "WebAdmin settings unavailable";
                                break;
                            case HubCommand::hublist:
                                job->error = dynamic_cast<const std::invalid_argument*>(&error) ?
                                    "Invalid hublist entry. Use !help hublist." : "Hublist entries unavailable";
                                break;
                            case HubCommand::reload: job->error = "Configuration reload refused. Current settings retained."; break;
                            case HubCommand::restart: job->error = "Hub restart refused. Check the saved configuration and audit."; break;
                            default: job->error = "Hub command unavailable"; break;
                            }
                        } catch (...) { job->error = "Hub command unavailable"; }
                        job->complete.store(true);
                    }
                });
            }
            shutdown.phase("Network/TLS startup and reactor");
            server.run(begin_drain);
            workers.finish();
            const auto result = api_failed.load() ? EXIT_FAILURE : signal_result();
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
            const bool interrupted = shutdown.signal() > 0 && !api_failed.load();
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
    };

    auto settings = std::move(parsed.settings);
    std::optional<dc24h::configuration::Settings> fallback;
    std::optional<RestartAudit> starting;
    for (;;) {
        if (shutdown.signal() != 0) {
            if (starting) {
                shutdown.phase("restart audit");
                finish_restart(*starting, false);
            }
            return signal_result();
        }
        std::optional<HubRestart> restart;
        bool startup_reached = false;
        int result = EXIT_FAILURE;
        try { result = serve_hub(settings, restart, starting, startup_reached); }
        catch (const std::exception& error) {
            shutdown.begin_shutdown();
            if (shutdown.signal() > 0) { result = EXIT_SUCCESS; }
            else {
                report_fatal_exception(settings.logging.language, "Startup failure: ", error);
            }
        }
        if (starting && !startup_reached) {
            shutdown.phase("restart audit");
            finish_restart(*starting, false);
            if (shutdown.signal() == 0 && result == EXIT_FAILURE && fallback) {
                dc24h::logging::report_diagnostic("Hub restart failed. Restoring previous startup settings.", true);
                settings = std::move(*fallback);
                fallback.reset();
                starting.reset();
                shutdown.finish_cycle();
                continue;
            }
        }
        if (!restart) { return shutdown.signal() < 0 ? EXIT_FAILURE : result; }
        fallback.emplace(std::move(settings));
        settings = std::move(restart->settings);
        starting = std::move(restart->audit);
        shutdown.finish_cycle();
    }
} catch (const std::exception& error) {
    report_fatal_exception(Language::us, "Startup failure: ", error);
    return EXIT_FAILURE;
}
