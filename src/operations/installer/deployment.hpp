#pragma once

#include "certificates.hpp"
#include "install_settings.hpp"

#include <string>
#include <string_view>

namespace dc24h::installer {

struct InstallPaths {
    explicit InstallPaths(std::optional<std::string> selected_home);
    void check(bool create = false) const;

    std::optional<std::string> home;
    fs::path hub;
    fs::path hub_state;
    fs::path web_config;
    fs::path web_auth;
    fs::path web_mail;
    fs::path hub_name_file;
    fs::path hub_profile_file;
    fs::path hub_language;
    fs::path ssl;
    std::vector<fs::path> managed_trees;
};

struct BootstrapOptions {
    bool update_hub_password = false;
    bool existing_database_account = false;
    bool keep_owners = false;
};

Json new_installation_record(const Json& plan);
Json prepare_installation_record(const Json& plan, bool reset, bool persist = true);
void validate_installation_record(const Json& record);
void publish_installation_record(const Json& record, bool replace = false);
std::optional<EndpointCertificate> current_certificate(
    const fs::path& source, const InstallPaths& paths, std::string_view target, const std::string& domain);
void check_install_endpoints(const fs::path& source, const InstallSettings& settings, const InstallPaths& paths);
void configure_certificates(const fs::path& source, InstallSettings& settings, const InstallPaths& paths,
                            const Fields& requested = {});
void create_hub_user(const InstallPaths& paths);
void prepare_hub_state(const Json& record, const std::string& hub_password, bool replace = false);
[[nodiscard]] std::string merge_language_catalog(std::string_view existing, std::string_view shipped);
void install_hub(const fs::path& source, const InstallSettings& settings, const InstallPaths& paths,
                 bool public_trust = true, bool replace = false);
std::string bootstrap_configuration(const fs::path& source, const Json& record, const InstallSettings& settings,
                                    const BootstrapOptions& options);
void bootstrap(const fs::path& source, const Json& record, const InstallSettings& settings,
               const BootstrapOptions& options = {});
Json database_operation(const std::string& mode, const DatabaseSettings& db, const Json& extra = Json::object());
Json record_inventory(const fs::path& source, const Json& record, const InstallSettings& settings, Json files);
void write_credentials_file(const Json& metadata, const InstallSettings& settings, uid_t uid = 0, gid_t gid = 0);
void build_release(const fs::path& source, const fs::path& build, const std::string& jobs, bool quiet = false);
void prepare_stage4_release(const fs::path& source, const fs::path& build, const fs::path& node_directory);
Json publish_release(const fs::path& support, const fs::path& source, const fs::path& build,
                     const InstallSettings& settings, bool prepared = false);
void terminal_install(const fs::path& source, const fs::path& support, const fs::path& config, bool reset);

} // namespace dc24h::installer
