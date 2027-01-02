#include "internal.hpp"

namespace dc24h::main_detail {

std::jthread start_hub_commands(dc24h::logging::Logger& logger, dc24h::core::Server& server,
    const dc24h::configuration::Settings& settings, dc24h::configuration::Settings& current,
    const dc24h::database::Options& database_options,
    const std::shared_ptr<dc24h::admin::LiveHubCommands>& hub_commands,
    const std::shared_ptr<dc24h::configuration::HubProfile>& hub_profile,
    const std::shared_ptr<dc24h::configuration::Hublist>& hublist,
    std::shared_ptr<const dc24h::network::LiveSettings>& live_settings,
    const std::optional<RestartAudit>& starting, bool& startup_reached,
    std::optional<HubRestart>& restart, const std::stop_token& stopping, int argc, char* argv[]) {
    return std::jthread([&logger, &server, &settings, &current, &database_options, &hub_commands,
    &hub_profile, &hublist, &live_settings, &starting, &startup_reached, &restart, argc, argv, stop=stopping] {
        using namespace dc24h;
        using admin::HubCommand;
        if (starting && server.wait_until_started()) {
            startup_reached = true;
            finish_restart(*starting, true, &logger);
        }
        if (!hub_commands) { return; }
        while (auto job = hub_commands->wait(stop)) {
            try {
                database::Connection connection(database_options);
                if (!api::active_hub_owner(connection, job->actor.account_id)) {
                    job->error = "This command requires an active Owner";
                } else if (job->command == HubCommand::webadmin) {
                    job->reply = api::webadmin_reply(*job, connection, *hub_profile, *hublist, settings.webadmin_auth, stop);
                } else if (job->command == HubCommand::messages) {
                    job->reply = api::message_actions_reply(*job, connection, *hub_profile);
                } else if (job->command == HubCommand::hublist) {
                    job->reply = api::hublist_reply(*job, connection, *hublist);
                } else if (job->command == HubCommand::sysinfo) {
                    job->reply = monitoring::system_information();
                } else if (job->command == HubCommand::reload) {
                    auto candidate = read_configuration(argc, argv);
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
                    auto candidate = read_configuration(argc, argv);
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
                    job->command == HubCommand::messages ? "Message action save result unknown. Refresh the list before retrying." :
                    "WebAdmin save result unknown. Read the setting before retrying.";
            } catch (const configuration::StaleReview&) {
                job->error = job->command == HubCommand::hublist ?
                    "Hublist entry differs from the requested value. Run !hublist to check it." :
                    job->command == HubCommand::messages ? "Message actions changed. Refresh the list before retrying." :
                    "WebAdmin setting changed during save. Read the setting before retrying.";
            } catch (const std::exception& error) {
                switch (job->command) {
                case HubCommand::webadmin:
                    job->error = dynamic_cast<const std::invalid_argument*>(&error) ? "Invalid WebAdmin value" : "WebAdmin settings unavailable";
                    break;
                case HubCommand::messages:
                    job->error = dynamic_cast<const std::invalid_argument*>(&error) ? "Invalid message action. Use !messages help." :
                        "Message actions unavailable.";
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

} // namespace dc24h::main_detail
