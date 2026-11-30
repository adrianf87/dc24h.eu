// Exact-head, offline beta-0.9 Stage III service/auth/recovery proof gate.
#include "ci_tool_common.hpp"

#include <array>
#include <iostream>

namespace {
using ci_tool::Json;
constexpr std::array dpkg_proofs{
    "actual_dpkg_installed_upgrade_downgrade",
    "valid_postinst_failure_required_explicit_previous_package_recovery",
    "previous_executable_hash_and_version_matched",
    "fresh_sql_and_five_store_preflight_succeeded",
    "independently_pinned_offline_hmac_and_anti_reuse_gate",
    "reopened_node_totp_revocation_audit_and_budget_state",
    "historical_maintenance_binary_installed_and_hashed",
    "historical_maintenance_actual_password_totp_and_browser_passkey",
    "historical_maintenance_pinned_status_adapter_ci_only",
    "historical_maintenance_independent_matched_v11_five_store_recovery",
    "actual_systemd_old_cpp_maintenance_start_restart_stop"};
constexpr std::array node_proofs{
    "compiled_node_production_only_dependencies",
    "actual_systemd_start_restart_stop", "unprivileged_systemd_service",
    "loopback_only_listener", "private_owner_only_five_file_state",
    "hardened_systemd_unit_properties"};

template <std::size_t N>
void check_report(const Json& record, const std::string& sha, const std::string& image,
                  const std::array<const char*, N>& proofs) {
    ci_tool::require(record.is_object() && record.value("schema", Json()) == 1 &&
        record.value("source_sha", Json()) == sha &&
        record.value("os_image", Json()) == image,
        "Stage III evidence is not bound to the checked-out head and OS");
    for (const char* proof : proofs)
        ci_tool::require(record.contains(proof) && record.at(proof).is_boolean() &&
                         record.at(proof) == true,
                         "Stage III evidence lacks a required executed proof");
}

Json evaluate(const Json& dpkg, const Json& node, const std::string& sha,
              const std::string& image) {
    ci_tool::require(ci_tool::valid_sha(sha) && ci_tool::ubuntu_image(image),
                     "Stage III gate requires exact SHA and hosted Ubuntu image");
    check_report(dpkg, sha, image, dpkg_proofs);
    check_report(node, sha, image, node_proofs);
    ci_tool::require(dpkg.value("production_package_or_rollback_claim", Json()) == false &&
                     node.value("production_service_changed", Json()) == false,
                     "Stage III proof must remain disposable CI-only");
    return {{"schema", 1}, {"source_sha", sha}, {"os_image", image},
        {"beta_0_9_9_old_installed_cpp_auth_browser_verified", true},
        {"beta_0_9_10_private_dirfd_regressions_required_in_unit_job", true},
        {"beta_0_9_11_hmac_six_component_recovery_verified", true},
        {"beta_0_9_12_actual_systemd_cpp_and_node_ci_verified", true},
        {"production_deployment_or_rollback_proven", false}};
}
} // namespace

int main(int argc, char** argv) {
    try {
        const auto args = ci_tool::arguments(argc, argv,
            {"--dpkg", "--systemd-node", "--sha", "--os-image", "--output"});
        const auto result = evaluate(ci_tool::read_json(args.at("--dpkg"), 262144),
            ci_tool::read_json(args.at("--systemd-node"), 262144),
            args.at("--sha"), args.at("--os-image"));
        ci_tool::write_exclusive(args.at("--output"), result);
        return 0;
    } catch (const std::exception& error) {
        // Every diagnostic is a fixed policy string, never a report field.
        std::cerr << "Stage III evidence rejected: " << error.what() << '\n';
        return 2;
    }
}
