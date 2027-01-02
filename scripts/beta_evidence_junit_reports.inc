QualificationCases qualification_junit(const fs::path& path) {
    try {
        if (!fs::is_regular_file(path)) {
            return {{"report", "NOT TESTED"}};
        }
        const auto cases = read_junit_cases(path, nullptr, true, true);
        require(!cases.empty(), "JUnit report contains no tests");
        static const std::regex safe_name(R"([a-zA-Z0-9][a-zA-Z0-9 _.,():'/+\-]{0,179})");
        static const std::regex unexpected_token(R"(\b(?:[a-fA-F0-9]{24,}|[0-9]{8})\b)");
        QualificationCases result;
        for (const auto& test : cases) {
            const auto valid = std::regex_match(test.name, safe_name) && !std::regex_search(test.name, unexpected_token);
            const auto outcome = test.outcome();
            result.emplace_back(valid ? test.name : "case " + std::to_string(result.size() + 1),
                                outcome == Case::Outcome::failed ? "FAIL" :
                                outcome == Case::Outcome::skipped ? "SKIP" : "PASS");
        }
        return result;
    } catch (const std::exception&) {
        return {{"invalid JUnit report", "FAIL"}};
    }
}

Json ci_junit_summary(const fs::path& junit, std::string_view suite, std::string_view sha) {
    static const std::regex suite_name("[A-Za-z0-9_.-]{1,80}");
    require(std::regex_match(suite.begin(), suite.end(), suite_name), "Invalid suite identifier");
    require(hex_string(sha, 40), "Exact source commit SHA is required");
    auto report = suite_summary(junit, DurationGroups::none);
    report.update(Json{{"schema", 1}, {"suite", suite}, {"commit_sha", sha}});
    return report;
}

Json ci_ctest_selection_summary(const fs::path& junit, const fs::path& selection) {
    std::set<std::string> expected;
    const auto catalog = Json::parse(read_file(selection));
    for (const auto& test : catalog.at("tests")) {
        const auto name = test.at("name").get<std::string>();
        require(!name.empty() && expected.insert(name).second, "Invalid or duplicate CTest selection");
    }
    const auto cases = read_junit_cases(junit, nullptr, true);
    require(!expected.empty() && cases.size() == expected.size(), "Incomplete CTest evidence");
    Json skipped = Json::array();
    for (const auto& test : cases) {
        require(expected.erase(test.name) == 1, "Unexpected or duplicate CTest result");
        const auto outcome = test.outcome();
        require(outcome != Case::Outcome::failed, "CTest reported a failure or invalid case status");
        if (outcome == Case::Outcome::skipped) {
            skipped.push_back(test.name);
        } else {
            require(test.status == "run", "Unexpected CTest status");
        }
    }
    std::sort(skipped.begin(), skipped.end());
    return {{"registered", cases.size()}, {"passed", cases.size() - skipped.size()},
            {"skipped", skipped}, {"failed", 0}, {"live_systemd_qualification", false}};
}

Json ci_timing_summary(const fs::path& ctest, const fs::path& browser, std::string_view image, std::string_view sha) {
    require(ubuntu_image(image), "Only hosted Ubuntu CI environments are supported");
    require(hex_string(sha, 40), "Exact source commit SHA is required");
    auto ctest_report = suite_summary(ctest, DurationGroups::ctest);
    auto browser_report = suite_summary(browser, DurationGroups::browser);
    return {{"schema", 1}, {"os", image}, {"commit_sha", sha},
        {"evidence", "hosted-ubuntu-test-duration-only"}, {"ctest", std::move(ctest_report)},
        {"browser", std::move(browser_report)}, {"capacity_claim", false},
        {"target_hardware_accepted", false}};
}

Json ci_provenance(const Json& report, std::string_view sha, std::string_view suite,
                   std::string_view image, std::string_view runner, std::string_view release) {
    require(beta06::valid_source_sha(sha), "Exact nonzero source SHA is required");
    static const std::regex suite_name("[A-Za-z0-9_.-]{1,80}");
    require(std::regex_match(suite.begin(), suite.end(), suite_name), "Invalid CI suite");
    require(ubuntu_image(image) && image.substr(7) == release, "Required Ubuntu image does not match the running OS");
    require(runner == "github-hosted", "Expected GitHub-hosted Ubuntu evidence");
    require(report.is_object() && report.size() == 7, "Incomplete or unreviewed CI result shape");
    require(integer(report, "schema", 1) && member(report, "commit_sha") == sha &&
            member(report, "suite") == suite && member(report, "state") == "passed" &&
            member(report, "tests").is_number_integer() && report.at("tests") > 0 &&
            integer(report, "failures", 0) && integer(report, "skipped", 0),
            "Wrong-head, skipped or failed CI evidence");
    return {{"schema", 1}, {"source_sha", sha}, {"os_image", image}, {"suite", suite},
            {"result", "passed"}, {"tests", report.at("tests")}, {"production_attestation", false}};
}

Json sarif_gate(const std::vector<fs::path>& paths) {
    const std::set<std::string> expected{"cpp", "javascript-typescript"};
    require(!paths.empty(), "Missing CodeQL SARIF results");
    std::set<std::string> languages;
    std::size_t total = 0, high = 0, errors = 0;
    for (const auto& path : paths) {
        const auto doc = Json::parse(read_file(path));
        const auto& runs = member(doc, "runs");
        require(member(doc, "version") == "2.1.0" && runs.is_array() && !runs.empty(), "Malformed CodeQL SARIF");
        auto name = path.filename().string();
        std::transform(name.begin(), name.end(), name.begin(),
                       [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
        if (name.ends_with(".sarif.json")) {
            name.resize(name.size() - 5);
        }
        for (const auto& run : runs) {
            const auto& driver = member(member(run, "tool"), "driver");
            require(member(driver, "name") == "CodeQL", "Unexpected SARIF analyzer");
            const auto& properties = member(run, "properties");
            auto language = member(properties, "semmle.formatSpecifier");
            if (language.is_null() || language == "") {
                language = member(properties, "language");
            }
            if (language.is_string() && expected.contains(language.get<std::string>())) {
                languages.insert(language.get<std::string>());
            }
            if (name == "cpp.sarif") {
                languages.insert("cpp");
            } else if (name == "javascript.sarif" || name == "javascript-typescript.sarif") {
                languages.insert("javascript-typescript");
            }
            const auto& definitions = member(driver, "rules");
            require(definitions.is_null() || definitions.is_array(), "Malformed CodeQL rules");
            std::map<std::string, Json> rules;
            for (const auto& rule : definitions) {
                if (member(rule, "id").is_string()) {
                    rules[rule.at("id").get<std::string>()] = rule;
                }
            }
            const auto& results = member(run, "results");
            require(results.is_array() || (run.is_object() && !run.contains("results")), "Malformed CodeQL results");
            for (const auto& result : results) {
                require(result.is_object(), "Malformed CodeQL finding");
                ++total;
                const auto& rule_id = member(result, "ruleId");
                const auto& rule = rules[rule_id.is_string() ? rule_id.get<std::string>() : ""];
                const auto level = result.value("level", member(member(rule, "defaultConfiguration"), "level"));
                errors += level == "error";
                const auto& props = member(result, "properties");
                const auto& score = props.contains("security-severity") ? props.at("security-severity") :
                    member(member(rule, "properties"), "security-severity");
                if (!score.is_null()) {
                    const auto severity = decimal(score);
                    require(std::isfinite(severity) && severity >= 0 && severity <= 10,
                            "Invalid CodeQL security severity");
                    high += severity >= 7;
                }
            }
        }
    }
    require(languages == expected, "Incomplete C++ and TypeScript CodeQL languages");
    require(high == 0 && errors == 0, "CodeQL blocking findings: high_security=" +
            std::to_string(high) + ", errors=" + std::to_string(errors));
    return {{"sarif_files", paths.size()}, {"languages", languages}, {"findings_total", total},
            {"high_security", high}, {"errors", errors}};
}

Json bounded_faults(const fs::path& junit, std::string_view sha, std::string_view image) {
    require(hex_string(sha, 40) && ubuntu_image(image), "Wrong-head or unapproved runner");
    const auto cases = junit_cases(junit);
    Json durations = Json::object();
    for (const auto* name : bounded_cases) {
        require(cases.contains(name), "Missing required fault test");
        const auto& item = cases.at(name);
        require(item.passed(), "Required bounded fault test did not pass");
        const auto duration = decimal(item.time);
        require(std::isfinite(duration) && duration >= 0 && duration <= 240, "Fault test exceeded terminal bound");
        durations[name] = std::round(duration * 1000) / 1000;
    }
    return {{"schema", 1}, {"source_sha", sha}, {"os_image", image}, {"required_cases", bounded_cases},
            {"case_seconds", durations}, {"case_terminal_bound_seconds", 240.0},
            {"all_required_fault_cases_passed", true}, {"read_only_aggregate_evidence", true},
            {"production_sla_claim", false}};
}

Json integrated_chaos(const fs::path& directory, const fs::path& junit, std::string_view sha,
                      std::string_view image) {
    require(hex_string(sha, 40) && ubuntu_image(image), "Wrong-head or unapproved runner");
    std::array<Json, evidence_files.size()> rows;
    for (std::size_t i = 0; i < rows.size(); ++i) {
        const auto path = directory / evidence_files[i];
        require(fs::is_regular_file(path) && fs::file_size(path) <= 65536, "Missing or oversized CI evidence");
        rows[i] = Json::parse(read_file(path));
        require(integer(rows[i], "schema", 1), "Invalid CI schema");
        if (i < 3 || i == 5) {
            require(member(rows[i], "source_sha") == sha && member(rows[i], "os_image") == image,
                    "Stale/wrong-head evidence");
        }
    }
    const auto& [auth, restore, rollback, endurance, probe, gate] = rows;
    require(member(endurance, "source_sha") == sha && member(endurance, "os") == image &&
            member(endurance, "ci_regression_gate_passed") == true &&
            member(endurance, "production_capacity_claim") == false, "Endurance regression or wrong provenance");
    const auto number = [&](std::string_view key) {
        const auto& value = member(auth, key);
        return value.is_number() ? value.get<double>() : NAN;
    };
    require(integer(auth, "requests", 24) && integer(auth, "success", 24) && integer(auth, "failure", 0) &&
            member(auth, "request_spacing_ms") == 1100 && member(auth, "batch_spacing_ms") == 2200 &&
            member(auth, "evidence") == "real-account-admin-node-apache-authenticated-totp" &&
            member(auth, "maintenance_mode") == true && member(auth, "hub_readonly_boundary_verified") == true &&
            member(auth, "capacity_claim") == false && member(auth, "synthetic_credentials_only") == true &&
            number("p99_ms") >= 0 && number("p99_ms") <= number("max_ci_p99_ms") &&
            number("successful_requests_per_second") > 0 && number("cpu_mean_percent_one_core") >= 0 &&
            number("cpu_mean_percent_one_core") <= 400, "Invalid authenticated workload evidence");
    for (const auto* key : {"account_admin", "gateway", "apache"}) {
        const auto& rss = member(member(auth, "rss_after_kib"), key);
        require(rss.is_number_integer() && rss > 0 && rss <= 524288, "Missing or implausible process RSS");
    }
    for (const auto* key : {"fresh_password_totp_login_accepted", "old_browser_cookie_refused",
                            "revoked_passkey_login_options_refused", "real_browser_webauthn_exercised",
                            "restored_browser_password_passkey_accepted", "restored_browser_summary_accepted",
                            "restored_browser_assertion_replay_refused", "restored_browser_revoke_invalidated_session",
                            "revoked_passkey_persisted_after_restart"}) {
        require(member(restore, key) == true, "Failed post-restore private authentication");
    }
    require(member(restore, "production_recovery_claim") == false &&
            member(rollback, "historical_binary_distinct") == true &&
            member(rollback, "previous_binary_database_status_accepted") == true &&
            member(rollback, "fresh_mariadb_v11_and_five_private_files_restored") == true &&
            member(rollback, "production_rollback_claim") == false &&
            member(rollback, "previous_version").is_string() && member(rollback, "current_version").is_string() &&
            member(rollback, "previous_version") != member(rollback, "current_version"),
            "Rollback is not distinct/fresh/matched");
    const auto& profiles = member(probe, "profiles");
    require(member(probe, "evidence") == "isolated-ubuntu-vm-only" && profiles.is_object() && profiles.size() == 2,
            "Missing ADC/ADCS real process sample");
    for (const auto* profile : {"adc", "adcs"}) {
        const auto& sample = member(profiles, profile);
        require(member(sample, "profile") == profile && integer(sample, "requests", 12) &&
                integer(sample, "success", 12) && integer(sample, "failure", 0) &&
                member(sample, "capacity_claim") == false, "Invalid equivalent ADC/ADCS smoke workload");
    }
    require(member(gate, "ci_regression_gate_passed") == true, "Authenticated baseline gate failed");
    const auto cases = junit_cases(junit);
    for (const auto* name : fault_cases) {
        require(cases.contains(name) && cases.at(name).passed(), "Missing/failed required fault test");
    }
    return {{"schema", 1}, {"source_sha", sha}, {"os_image", image},
            {"evidence", "bounded-disposable-chaos-with-independent-aggregate-gates"},
            {"required_fault_cases", fault_cases}, {"evidence_files", evidence_files},
            {"authenticated_requests", 24}, {"adc_adcs_smoke_each", 12},
            {"ci_regression_gate_passed", true}, {"production_claim", false},
            {"limitations", {"Separate synthetic fault windows; no atomic cross-process chaos transaction",
                "No production capacity/RPO/RTO; browser ceremony is disposable only",
                "No DC++/AirDC++ interoperability guarantee"}}};
}

const std::map<std::string, std::string> client_pins{
    {"ubuntu-22.04", "1.22.1-3"}, {"ubuntu-24.04", "1.23.1-1build2"}, {"ubuntu-26.04", "1.23.1-1.1"}};

const std::map<std::string, std::string> client_capabilities{
    {"adc_guest_login", "adc.ncdc"},
    {"adcs_guest_login", "adcs.ncdc"},
    {"adc_adcs_registered_password", "accounts.adc_authentication.process"},
    {"adc_tth_search", "adc.tth.ncdc"},
    {"adcs_tth_search", "adcs.tth.ncdc"},
    {"adc_active_passive", "adc.activepassive.ncdc"},
    {"adcs_active_passive", "adcs.activepassive.ncdc"},
    {"adc_capability_negotiation", "adc.capabilities.ncdc"},
    {"adcs_capability_negotiation", "adcs.capabilities.ncdc"},
    {"adc_ctm", "adc.ctm.ncdc"},
    {"adcs_ctm", "adcs.ctm.ncdc"},
    {"adc_rcm", "adc.rcm.ncdc"},
    {"adcs_rcm", "adcs.rcm.ncdc"},
    {"adc_ctm_tls_peer", "adc.ctm.adcs.ncdc"},
    {"adcs_ctm_tls_peer", "adcs.ctm.adcs.ncdc"},
    {"adc_rcm_tls_peer", "adc.rcm.adcs.ncdc"},
    {"adcs_rcm_tls_peer", "adcs.rcm.adcs.ncdc"},
    {"adc_search_permission_refusal", "adc.searchsecurity.ncdc"},
    {"adcs_search_permission_refusal", "adcs.searchsecurity.ncdc"},
    {"adc_transfer_token_scope", "adc.tokens.ncdc"},
    {"adcs_transfer_token_scope", "adcs.tokens.ncdc"},
    {"adc_transfer_limit_refusal", "adc.transferlimits.ncdc"},
    {"adcs_transfer_limit_refusal", "adcs.transferlimits.ncdc"},
    {"adc_transfer_error_recovery", "adc.transfererrors.ncdc"},
    {"adcs_transfer_error_recovery", "adcs.transfererrors.ncdc"},
};

ClientStates junit_states(const fs::path& junit, const std::set<std::string>& required, bool browser) {
    const auto cases = junit_cases(junit, &required);
    ClientStates states;
    for (const auto& [name, item] : cases) {
        const auto seconds = decimal(item.time);
        const auto duration_ok = std::isfinite(seconds) && (browser ? seconds > 0 : seconds >= 0);
        states.emplace(name, item.passed() && duration_ok ? "passed" : "failed");
    }
    return states;
}

ClientStates client_tests(const fs::path& junit) {
    const auto cases = junit_cases(junit);
    ClientStates states;
    for (const auto& [_, name] : client_capabilities) {
        if (const auto it = cases.find(name); it != cases.end()) {
            const auto& item = it->second;
            const auto seconds = decimal(item.time);
            states[name] = item.passed() && std::isfinite(seconds) && seconds >= 0 ? "passed" : "failed";
        }
    }
    return states;
}
