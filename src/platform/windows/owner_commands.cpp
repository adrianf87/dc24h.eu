#include "owner_commands.hpp"
#include "private_pipe.hpp"
#include "stage4_pipe.hpp"
#include "../../configuration/internal.hpp"
#include "dc24h/accounts/adc_authentication.hpp"
#include "dc24h/adcs/tls.hpp"
#include "dc24h/api/webadmin.hpp"
#include "dc24h/audit/repository.hpp"

#include <psapi.h>

namespace dc24h::windows {
namespace {

std::string system_information() {
    SYSTEM_INFO system{};
    GetNativeSystemInfo(&system);
    std::string result = "System: Windows";
    switch (system.wProcessorArchitecture) {
    case PROCESSOR_ARCHITECTURE_AMD64: result += "\nArchitecture: x86-64"; break;
    case PROCESSOR_ARCHITECTURE_ARM64: result += "\nArchitecture: ARM64"; break;
    case PROCESSOR_ARCHITECTURE_INTEL: result += "\nArchitecture: x86"; break;
    default: break;
    }
    result += "\nLogical CPUs: " + std::to_string(GetActiveProcessorCount(ALL_PROCESSOR_GROUPS));
    constexpr std::uint64_t mib = 1024 * 1024;
    MEMORYSTATUSEX memory{};
    memory.dwLength = sizeof memory;
    if (GlobalMemoryStatusEx(&memory)) {
        result += "\nRAM: " + std::to_string(memory.ullTotalPhys / mib) + " MiB total, " +
            std::to_string(memory.ullAvailPhys / mib) + " MiB free";
    }
    result += "\nSystem uptime: " + std::to_string(GetTickCount64() / 1000) + " s";
    PROCESS_MEMORY_COUNTERS usage{};
    usage.cb = sizeof usage;
    if (K32GetProcessMemoryInfo(GetCurrentProcess(), &usage, sizeof usage)) {
        result += "\nHub RSS: " + std::to_string(usage.WorkingSetSize / mib) + " MiB";
    }
    return result;
}

std::string request_host(const Settings& settings, accounts::AccountId actor, std::string_view key,
    std::optional<std::string_view> value, std::stop_token stop) {
    if (settings.live_token.empty() || stop.stop_requested()) { return {}; }
    auto peer = current_sid();
    const auto principals = settings.live_same_user ? PipeTokenPrincipals{std::move(peer), {}} :
        PipeTokenPrincipals{private_pipe::lookup_service_sid(L"NT SERVICE\\dc24h-stage4"), std::move(peer)};
    std::string body = value ? "operation=set" : "operation=get";
    body += "&actor_id=" + std::to_string(actor.value()) + "&key=" + std::string(key);
    if (value) {
        body += "&value=";
        constexpr char hex[] = "0123456789ABCDEF";
        for (const auto character : *value) {
            const auto byte = static_cast<unsigned char>(character);
            body += '%';
            body += hex[byte >> 4];
            body += hex[byte & 15];
        }
    }
    private_pipe::Erase erase_body{body};
    auto request = "POST " + std::string(api::webadmin_host_path) + " HTTP/1.1\r\nHost: localhost\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: " + std::to_string(body.size()) +
        "\r\nConnection: close\r\n\r\n" + body;
    private_pipe::Erase erase_request{request};
    try { return stage4_host_api_request(settings.live_token, principals, request); }
    catch (const std::exception&) {
        if (value) { throw configuration::WriteOutcomeUnknown(); }
        return {};
    }
}

void reload(const Settings& current, const Settings& candidate, configuration::HubProfile& profile,
    configuration::Hublist& hublist, OwnerCommandUpdates& updates) {
    if (bool(current.protocol_configuration) != bool(candidate.protocol_configuration)) {
        throw configuration::ReloadRequiresRestart();
    }
    chat::Settings chat;
    chat.policy = candidate.login.chat;
    chat.welcome_enabled = candidate.login.welcome_text.has_value();
    chat.welcome_message = candidate.login.welcome_text.value_or("");
    chat.motd = candidate.login.motd_text.value_or("");
    auto preferences = std::make_shared<const network::LiveSettings>(candidate.idle_timeout, chat);
    if (current.protocol_configuration) {
        auto active = *current.protocol_configuration;
        active.motd_file = candidate.protocol_configuration->motd_file;
        configuration::detail::reject_alias(active.motd_file,
            {current.gateway_token, current.live_token, current.remote_token}, "MOTD must use a separate public file");
        configuration::validate(active);
        configuration::reload_hub_files(*candidate.protocol_configuration, profile, hublist);
    }
    std::atomic_store(&updates.preferences, std::move(preferences));
}

void verify_restart(const Settings& candidate, std::stop_token stop) {
    if (!candidate.account_key.empty()) { (void)accounts::AdcSecretKey::load(candidate.account_key); }
    if (!candidate.adcs_listeners.empty()) {
        (void)adcs::Context(candidate.certificate, candidate.private_key, candidate.tls_reload_hostname, stop);
    }
    if (candidate.database.enabled) {
        auto options = candidate.database;
        options.shutdown = stop;
        database::Connection connection(options);
        const auto schema = database::inspect_migrations(connection);
        if (schema.dirty || schema.pending || schema.current_version != database::migration_catalog().size()) {
            throw std::runtime_error("Hub restart requires current database migrations");
        }
    }
}

void report_failure(admin::HubCommandJob& job, const std::exception& error) {
    using admin::HubCommand;
    if (dynamic_cast<const configuration::ReloadRequiresRestart*>(&error)) {
        job.error = "Configuration file paths changed. Use !restart to apply them.";
    } else if (dynamic_cast<const hublist::EntryLimitInUse*>(&error)) {
        job.error = "Remove hublist entries above the new limit first.";
    } else if (dynamic_cast<const configuration::WriteOutcomeUnknown*>(&error)) {
        job.error = job.command == HubCommand::hublist ? "Hublist save result unknown. Run !hublist before retrying." :
            job.command == HubCommand::messages ? "Message action save result unknown. Refresh the list before retrying." :
            "WebAdmin save result unknown. Read the setting before retrying.";
    } else if (dynamic_cast<const configuration::StaleReview*>(&error)) {
        job.error = job.command == HubCommand::hublist ?
            "Hublist entry differs from the requested value. Run !hublist to check it." :
            job.command == HubCommand::messages ? "Message actions changed. Refresh the list before retrying." :
            "WebAdmin setting changed during save. Read the setting before retrying.";
    } else {
        switch (job.command) {
        case HubCommand::webadmin:
            job.error = dynamic_cast<const std::invalid_argument*>(&error) ? "Invalid WebAdmin value" : "WebAdmin settings unavailable";
            break;
        case HubCommand::messages:
            job.error = dynamic_cast<const std::invalid_argument*>(&error) ? "Invalid message action. Use !messages help." :
                "Message actions unavailable.";
            break;
        case HubCommand::hublist:
            job.error = dynamic_cast<const std::invalid_argument*>(&error) ?
                "Invalid hublist entry. Use !help hublist." : "Hublist entries unavailable";
            break;
        case HubCommand::reload: job.error = "Configuration reload refused. Current settings retained."; break;
        case HubCommand::restart: job.error = "Hub restart refused. Check the saved configuration and audit."; break;
        default: job.error = "Hub command unavailable"; break;
        }
    }
}

} // namespace

std::jthread start_owner_commands(const Settings& settings, const std::shared_ptr<admin::LiveHubCommands>& commands,
    const ReadSettings& read_settings, OwnerCommandUpdates& updates, logging::Logger& logger, std::stop_token outer_stop) {
    if (!commands) { return {}; }
    configuration::Settings fallback;
    fallback.network.users = settings.login.users;
    fallback.hub_profile = settings.login.hub_profile;
    if (settings.login.hublist) { fallback.hublist = *settings.login.hublist; }
    auto profile = settings.editable_profile ? settings.editable_profile : std::make_shared<configuration::HubProfile>(fallback);
    auto hublist = settings.editable_hublist ? settings.editable_hublist : std::make_shared<configuration::Hublist>(fallback);
    return std::jthread([&settings, &read_settings, &updates, &logger, commands, outer_stop,
        profile = std::move(profile), hublist = std::move(hublist)](std::stop_token worker_stop) {
        std::stop_source shutdown;
        const auto cancel = [&] { shutdown.request_stop(); };
        const std::stop_callback cancel_outer(outer_stop, cancel);
        const std::stop_callback cancel_worker(worker_stop, cancel);
        const auto stop = shutdown.get_token();
        auto options = settings.database;
        options.shutdown = stop;
        while (auto job = commands->wait(stop)) {
            try {
                using admin::HubCommand;
                database::Connection connection(options);
                const auto actor = job->actor.account_id;
                if (!api::active_hub_owner(connection, actor)) { job->error = "This command requires an active Owner"; }
                else if (job->command == HubCommand::webadmin) {
                    job->reply = api::webadmin_reply(*job, connection, *profile, *hublist,
                        [&](auto id, auto key, auto value) { return request_host(settings, id, key, value, stop); });
                } else if (job->command == HubCommand::messages) {
                    job->reply = api::message_actions_reply(*job, connection, *profile);
                } else if (job->command == HubCommand::hublist) { job->reply = api::hublist_reply(*job, connection, *hublist); }
                else if (job->command == HubCommand::sysinfo) { job->reply = system_information(); }
                else if (job->command == HubCommand::reload) {
                    reload(settings, read_settings(), *profile, *hublist, updates);
                    job->reply = "Hub configuration reloaded";
                    logger.info("Hub configuration reloaded");
                } else if (job->command == HubCommand::restart) {
                    auto candidate = read_settings();
                    verify_restart(candidate, stop);
                    if (stop.stop_requested() || !api::active_hub_owner(connection, actor)) {
                        job->error = "Hub restart refused";
                    } else {
                        job->reply = "Hub restarting. Reconnect in a moment.";
                        RestartRequest restart{std::move(candidate), {settings.database, actor.value(), 0}, {}};
                        restart.audit.database.shutdown = {};
                        restart.audit.event = audit::Repository(connection).begin_service("hub.restart", actor.value(), bans::Directory::now());
                        updates.restart.emplace(std::move(restart));
                        job->restart = true;
                    }
                }
            } catch (const std::exception& error) { report_failure(*job, error); }
            catch (...) { job->error = "Hub command unavailable"; }
            job->complete.store(true);
        }
    });
}

} // namespace dc24h::windows
