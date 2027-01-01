void verify_artifact_report(std::string_view name, const Json& report, bool historical) {
    if (name == "dc24h-rebrand-preflight.json" || name == "twilight-stage6-preflight.json") {
        verify_preflight(name, report);
    } else if (name == "twilight-stage4-name-migration.json") {
        require(flags(report, true, {"actual_two_distinct_package_names", "clean_old_name_install",
                "new_name_refused_without_explicit_old_purge", "failed_new_install_refused_and_old_name_restored",
                "explicit_old_to_new_migration", "legacy_install_refused_while_twilight_installed",
                "actual_new_to_old_name_rollback", "binary_and_account_admin_hashes_verified",
                "inert_package_units_not_enabled_or_active", "systemd_owner_marker_required",
                "systemd_conflict_stopped_old_without_parallel_activation", "synthetic_systemd_rollback_restored_old"}) &&
                member(report, "legacy_package") == deb::legacy_package &&
                (member(report, "twilight_package") == deb::package ||
                 member(report, "twilight_package") == "dc24h-twilight-ci-fixture") &&
                member(report, "production_deployment_or_migration_claim") == false &&
                hex_field(report, "legacy_hub_sha256") && hex_field(report, "twilight_hub_sha256") &&
                report["legacy_hub_sha256"] != report["twilight_hub_sha256"], "Unreviewed Stage IV name transition evidence");
    } else if (name == "twilight-stage4-migration-gate.json") {
        require(flags(report, true, {"two_distinct_package_names_transition_verified",
                "negative_and_failed_transition_refused_without_silent_replacement",
                "actual_old_new_old_package_and_unit_rehearsal_verified", "github_hosted_ci_only"}) &&
                member(report, "production_upgrade_or_migration_authorized") == false, "Unreviewed Stage IV transition acceptance");
    } else if (name == "beta09-os-provenance.json") {
        require(has_public_apt_inventory(report, historical) && hex_field(report, "npm_lock_sha256"),
                "Missing or exaggerated GitHub-hosted build/apt provenance");
    } else if (name == "beta07-npm-audit.json") {
        const auto& unresolved = member(report, "unreviewed_high_or_critical");
        require(flags(report, true, {"production_dependencies_audited"}) &&
                flags(report, false, {"raw_advisories_exported", "production_release_approved"}) &&
                unresolved.is_number_integer() && unresolved == 0 && successful_advisory_totals(report),
                "Missing successful production dependency audit");
    } else if (name == "beta08-build-chain-audit.json") {
        require_build_chain_audit(report);
        require(hex_field(report, "npm_lock_sha256") && successful_advisory_totals(report),
                "Missing audited lockfile or invalid build-chain advisory totals");
    } else if (name == "beta09-security-envelope.json") {
        verify_performance(report);
    } else if (name == "beta09-stage3-gate.json") {
        require(flags(report, true, {"beta_0_9_9_old_installed_cpp_auth_browser_verified",
                "beta_0_9_10_private_dirfd_regressions_required_in_unit_job",
                "beta_0_9_11_hmac_six_component_recovery_verified", "beta_0_9_12_actual_systemd_cpp_and_node_ci_verified"}) &&
                member(report, "production_deployment_or_rollback_proven") == false,
                "Missing genuine old-binary recovery and authentication evidence");
    } else if (name == "beta09-systemd-node.json") {
        require(flags(report, true, {"compiled_node_production_only_dependencies", "actual_systemd_start_restart_stop",
                "unprivileged_systemd_service", "loopback_only_listener", "private_owner_only_five_file_state",
                "hardened_systemd_unit_properties"}) && member(report, "production_service_changed") == false,
                "Incomplete isolated Node systemd lifecycle evidence");
    } else if (name == "beta09-fuzz-envelope.json") {
        const auto& observed = member(report, "observed_runs");
        require(member(report, "both_required_fuzz_checks_passed") == true &&
                member(report, "distinct_fuzzer_profiles") == Json::array({"adc_parser", "adc_fragments"}) &&
                member(report, "required_runs") == 2048 && observed.is_number_integer() && observed >= 2048 &&
                member(report, "sanitizer_findings") == 0 && member(report, "raw_inputs_exported") == false,
                "Incomplete bounded dual fuzz profiles");
    } else if (name == "tsan-provenance.json") {
        const auto& tests = member(report, "tests");
        require(member(report, "result") == "passed" && member(report, "suite") == "beta08-tsan" &&
                tests.is_number_integer() && tests >= 8, "TSAN evidence missing required routing/concurrency cases");
    }
}
