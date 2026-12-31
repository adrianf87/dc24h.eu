#pragma once

#include "dc24h/logging/logger.hpp"
#include "dc24h/database/database.hpp"
#include "dc24h/api/server.hpp"
#include "dc24h/configuration/hub_profile.hpp"
#include "dc24h/configuration/hublist.hpp"
#include "dc24h/network/tcp_server.hpp"
#include "dc24h/text/public_text.hpp"

#include <string>
#include <array>
#include <stdexcept>
#include <string_view>
#include <utility>
#include <vector>

namespace dc24h::configuration {
struct AuthenticationSettings {
    bool enabled{false};
    std::string key_file;
    std::size_t max_accounts{1024};
    bool require_tls{true};
};

struct Settings {
    network::Options network;
    logging::Options logging;
    database::Options database;
    api::Options api;
    // Supplied by the hub launcher for Owner commands.
    api::Options webadmin_auth;
    AuthenticationSettings authentication;
    hub::Profile hub_profile;
    std::string hub_name_file;
    std::string hub_profile_file;
    std::string hub_language_directory;
    hublist::Settings hublist;
    std::string hublist_file;
    std::string motd_file;
    // Parsing provenance for CLI overrides and INI file protection.
    bool implicit_plain_listener{true};
    bool max_users_from_cli{false};
    std::string source_file;
    std::optional<storage::FileIdentity> source_identity;
};

struct CommandLine {
    Settings settings;
    bool check_only{false};
    bool check_database{false};
    bool migrate_database{false};
    bool database_status{false};
    std::string backup_database;
    std::string restore_database;
    std::string verify_database_backup;
    bool show_configuration{false};
    bool show_help{false};
    bool show_version{false};
};

// Bounded UTF-8 INI syntax parsing, no environment expansion or includes.
// Apply validate() after CLI overrides for cross-field validity.
[[nodiscard]] Settings load_file(const std::string& filename);
[[nodiscard]] i18n::Language argument_language(int argc, char* const argv[]) noexcept;
// Load --config first, then apply CLI overrides in argument order.
[[nodiscard]] CommandLine parse_arguments(int argc, char* const argv[], Settings initial = {});
void validate(const Settings& settings);
[[nodiscard]] logging::Options logging_options(const Settings& settings);
// Re-read both profile and hublist and publish only after both validate.
// The files selected at startup remain the write destinations for WebAdmin.
void reload_hub_files(const Settings& settings, HubProfile& profile, Hublist& hublist);
// Validates settings but never reads credentials, connects SQL, binds or logs.
[[nodiscard]] api::ConfigurationSnapshot public_settings(const Settings& settings, bool maintenance = false);

// Read-only maintenance configuration review. No passwords, private paths,
// file bytes or arbitrary INI keys are exposed. The active values belong to
// the maintenance process, not to a separately running hub.
struct ReviewOption { std::string key; std::string value; };
using ReviewOptions = std::array<ReviewOption, 4>;
struct ReviewSnapshot {
    std::string revision;
    ReviewOptions saved;
    ReviewOptions active;
    bool matches_active{};
};
class StaleReview : public std::runtime_error {
public:
    StaleReview() : std::runtime_error("Stale configuration revision") {}
};
class WriteOutcomeUnknown : public std::runtime_error {
public:
    WriteOutcomeUnknown() : std::runtime_error("Configuration file outcome requires operator inspection") {}
};
class ReloadRequiresRestart : public std::runtime_error {
public:
    ReloadRequiresRestart() : std::runtime_error("Hub configuration file paths changed") {}
};
enum class IdleDisableAuthorization { forbidden, confirmation_required, confirmed };
class IdleDisableRefused : public std::runtime_error {
public:
    explicit IdleDisableRefused(IdleDisableAuthorization authorization)
        : std::runtime_error("Disabling idle expiry requires Owner confirmation"), reason(authorization) {}
    const IdleDisableAuthorization reason;
};
class Review final {
public:
    explicit Review(const Settings& active);
    ~Review();
    Review(const Review&) = delete;
    Review& operator=(const Review&) = delete;
    [[nodiscard]] ReviewSnapshot read() const;
    // Validates one to four distinct allowlisted changes in memory; never writes.
    // Repeated keys are rejected, consistent with write_candidate().
    // Throws StaleReview if the file changed after the caller's read.
    [[nodiscard]] bool validate_candidate(std::string_view revision,
        const std::vector<std::pair<std::string, std::string>>& changes) const;
    // Both operations use a fixed local INI path, exclusive advisory lock,
    // per-file revision and atomic same-directory rename. Never accept paths.
    // A durable sidecar backup is written before the primary replacement.
    [[nodiscard]] std::string write_candidate(std::string_view revision,
        const std::vector<std::pair<std::string, std::string>>& changes,
        IdleDisableAuthorization idle_disable = IdleDisableAuthorization::forbidden) const;
    [[nodiscard]] std::string restore_backup(std::string_view revision,
        IdleDisableAuthorization idle_disable = IdleDisableAuthorization::forbidden) const;
private:
    std::string filename_;
    ReviewOptions active_;
    std::array<unsigned char, 32> revision_key_{};
    [[nodiscard]] std::string revision_for(std::string_view file) const;
};

} // namespace dc24h::configuration
