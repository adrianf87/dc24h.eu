#pragma once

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
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>

namespace dc24h::main_detail {

using dc24h::i18n::Language;

inline constexpr auto unexpected_error = "Unexpected process error";

struct RestartAudit {
    dc24h::database::Options database;
    std::uint64_t actor, event;
};

struct HubRestart {
    dc24h::configuration::Settings settings;
    RestartAudit audit;
};

class DatabaseStatus {
public:
    struct Snapshot {
        std::optional<dc24h::api::DatabaseObservation> database;
        dc24h::api::PolicyRefreshObservation account_refresh;
    };

    void note_initial_connection() {
        std::lock_guard lock(mutex_);
        snapshot_.database = dc24h::api::DatabaseObservation{true, std::chrono::system_clock::now()};
    }

    dc24h::api::DatabaseObservation::Change publish(bool reachable, std::optional<bool> scheduled) {
        std::lock_guard lock(mutex_);
        const auto now = std::chrono::system_clock::now();
        if (!snapshot_.database) { snapshot_.database = dc24h::api::DatabaseObservation{reachable, now}; }
        return snapshot_.database->record(reachable, scheduled, now);
    }

    void note_account_refresh(bool healthy) {
        std::lock_guard lock(mutex_);
        snapshot_.account_refresh.record(healthy, std::chrono::system_clock::now());
    }

    [[nodiscard]] Snapshot read() const {
        std::lock_guard lock(mutex_);
        return snapshot_;
    }

private:
    mutable std::mutex mutex_;
    Snapshot snapshot_;
};

std::string safe_error(const std::exception& error);
void report_fatal_error(Language language, std::string_view prefix, std::string_view reason,
    bool usage = false) noexcept;
void report_fatal_exception(Language language, std::string_view prefix, const std::exception& error,
    bool usage = false) noexcept;
void apply_hub_environment(dc24h::configuration::Settings& settings);
void verify_hub_files(const dc24h::configuration::Settings& settings, std::stop_token shutdown);
dc24h::configuration::Settings read_configuration(int argc, char* argv[]);
void finish_restart(const RestartAudit& record, bool succeeded, dc24h::logging::Logger* logger = nullptr);

int serve_hub(dc24h::configuration::Settings& current, std::optional<HubRestart>& restart,
    const std::optional<RestartAudit>& starting, bool& startup_reached,
    dc24h::core::ShutdownController& shutdown, int argc, char* argv[]);

int run_hub(dc24h::configuration::Settings& settings, dc24h::core::ShutdownController& shutdown,
    int argc, char* argv[]);

int run_database_command(const dc24h::configuration::CommandLine& parsed, Language language,
    dc24h::core::ShutdownController& shutdown);

// Factories borrow the hub-cycle state. serve_hub joins all returned workers
// and destroys the API before any referenced objects leave scope.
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
    const DatabaseStatus& database_status, dc24h::api::TlsReload& tls_reload);

std::jthread start_ban_refresh(dc24h::logging::Logger& logger, dc24h::network::TcpServer& network,
    const dc24h::database::Options& database_options, DatabaseStatus& database_status,
    std::shared_ptr<const dc24h::bans::Directory>& initial_bans, const std::stop_token& stopping);

std::jthread start_account_refresh(dc24h::logging::Logger& logger, dc24h::network::TcpServer& network,
    const dc24h::database::Options& database_options, DatabaseStatus& database_status,
    std::shared_ptr<const dc24h::accounts::AdcAuthenticationDirectory> initial, std::stop_token stopping);

std::jthread start_hub_commands(dc24h::logging::Logger& logger, dc24h::network::TcpServer& network,
    const dc24h::configuration::Settings& settings, dc24h::configuration::Settings& current,
    const dc24h::database::Options& database_options,
    const std::shared_ptr<dc24h::admin::LiveHubCommands>& hub_commands,
    const std::shared_ptr<dc24h::configuration::HubProfile>& hub_profile,
    const std::shared_ptr<dc24h::configuration::Hublist>& hublist,
    std::shared_ptr<const dc24h::network::LiveSettings>& live_settings,
    const std::optional<RestartAudit>& starting, bool& startup_reached,
    std::optional<HubRestart>& restart, const std::stop_token& stopping, int argc, char* argv[]);

} // namespace dc24h::main_detail
