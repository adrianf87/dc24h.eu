#pragma once

#include "beta_test_support.hpp"

#include <array>
#include <map>
#include <optional>

namespace beta_test {
inline constexpr std::array required_apt{"g++", "cmake", "libssl-dev", "libcurl4-openssl-dev",
    "libmariadb-dev", "libgcrypt20-dev", "libutf8proc-dev", "openssl", "ncdc"};
inline constexpr std::array dpkg_proofs{"actual_dpkg_installed_upgrade_downgrade",
    "valid_postinst_failure_required_explicit_previous_package_recovery",
    "previous_executable_hash_and_version_matched", "fresh_sql_and_five_store_preflight_succeeded",
    "independently_pinned_offline_hmac_and_anti_reuse_gate", "reopened_node_totp_revocation_audit_and_budget_state",
    "historical_maintenance_binary_installed_and_hashed", "historical_maintenance_actual_password_totp_and_browser_passkey",
    "historical_maintenance_pinned_status_adapter_ci_only", "historical_maintenance_independent_matched_v11_five_store_recovery",
    "actual_systemd_old_cpp_maintenance_start_restart_stop"};
inline constexpr std::array node_proofs{"compiled_node_production_only_dependencies",
    "actual_systemd_start_restart_stop", "unprivileged_systemd_service", "loopback_only_listener",
    "private_owner_only_five_file_state", "hardened_systemd_unit_properties"};
inline constexpr std::array stage3_proofs{"beta_0_9_9_old_installed_cpp_auth_browser_verified",
    "beta_0_9_10_private_dirfd_regressions_required_in_unit_job", "beta_0_9_11_hmac_six_component_recovery_verified",
    "beta_0_9_12_actual_systemd_cpp_and_node_ci_verified"};

struct ToolchainVersions {
    std::string compiler;
    std::string node;
    std::string npm;
    std::string cmake;
};

extern const std::map<std::string, std::vector<std::string>> beta09_patch_cases;
Json read_beta09_report(const fs::path& path, std::optional<std::string_view> expected_sha256 = std::nullopt);
bool beta09_report_matches(const Json& report, std::string_view sha, std::string_view image);
bool has_public_apt_inventory(const Json& report, bool allow_historical = false);
Json beta09_os_provenance(const fs::path& root, std::string_view sha, std::string_view checkout, std::string_view image,
                          std::string_view os_version, const Json& runner, std::string_view raw_apt,
                          const ToolchainVersions& versions);
Json beta09_security_envelope(std::string_view sha, std::string_view image, const Json& adc, const Json& https,
                              const Json& transport, const Json& faults, const Json& provenance);
Json beta09_stage1(const fs::path& junit, const Json& ncdc, std::string_view sha, std::string_view image);
Json beta09_stage3(const fs::path& dpkg, const fs::path& node, std::string_view sha, std::string_view image);
Json beta09_candidate(const fs::path& root, std::string_view sha, const fs::path& reports,
                      const fs::path& hardening, const std::optional<Json>& github = std::nullopt);
} // namespace beta_test
