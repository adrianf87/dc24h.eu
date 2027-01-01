std::uint64_t count(const Json& report, const char* key) {
    const auto& value = report.at(key);
    require(value.is_number_integer() && (value.is_number_unsigned() || value.get<std::int64_t>() >= 0),
            "Expected a nonnegative integer for " + std::string(key));
    return value.get<std::uint64_t>();
}

Names names(const Json& values) {
    require(values.is_array(), "Expected an array of names");
    auto unique = values.get<Names>();
    require(unique.size() == values.size(), "Unexpected duplicate evidence name");
    return unique;
}

void verify_ctest(const Json& report, std::uint64_t minimum, const Names& allowed_skips) {
    const auto registered = count(report, "registered");
    const auto passed = count(report, "passed");
    const auto skips = names(report.at("skipped"));
    require(registered >= minimum && skips.size() <= registered && passed == registered - skips.size() &&
            std::ranges::includes(allowed_skips, skips) &&
            count(report, "failed") == 0, "Incomplete CTest evidence");
}

void verify_node(const Json& report, std::uint64_t allowed_skips = 0) {
    const auto tests = count(report, "tests");
    const auto passed = count(report, "pass");
    const auto skipped = count(report, "skipped");
    require(skipped <= allowed_skips && tests > skipped && passed == tests - skipped &&
            count(report, "fail") == 0 && count(report, "cancelled") == 0 && count(report, "todo") == 0,
            "Incomplete Node suite");
}

void verify_browser(const Json& report) {
    require(count(report, "expected") > 0 && count(report, "unexpected") == 0 &&
            count(report, "flaky") == 0 && count(report, "skipped") == 0, "Incomplete browser suite");
}

void verify_fuzz(const Json& rows) {
    require(rows.is_array() && rows.size() == fuzz_limits.size(), "Missing fuzz profiles");
    Names profiles;
    for (const auto& row : rows) {
        const auto& profile = row.at("profile").get_ref<const std::string&>();
        const auto limit = fuzz_limits.find(profile);
        require(limit != fuzz_limits.end() && profiles.insert(profile).second, "Wrong or duplicate fuzz profile");
        require(count(row, "seed") == 424242 && count(row, "runs") >= 1024 &&
                count(row, "input_max_bytes") == limit->second && count(row, "rss_limit_mib") == 512,
                "Incomplete bounded fuzz evidence");
    }
}

double metric(const Json& row, const char* key) {
    const auto& value = row.at(key);
    require(value.is_number(), "Expected a numeric endurance metric");
    const auto number = value.get<double>();
    require(std::isfinite(number) && number >= 0, "Invalid endurance metric");
    return number;
}

void verify_endurance(const Json& profiles) {
    require(profiles.is_object() && profiles.size() == endurance_limits.size(), "Incomplete endurance profiles");
    for (const auto& [profile, max_p99] : endurance_limits) {
        const auto& row = profiles.at(profile);
        require(count(row, "windows") == 3 && count(row, "requests") == 96 && count(row, "failures") == 0 &&
                row.at("max_ci_p99_ms") == max_p99 && row.at("min_ci_rps") == 3.2 &&
                row.at("max_ci_rss_growth_kib") == 32768, "Wrong endurance policy");
        require(metric(row, "observed_max_p99_ms") <= max_p99 && metric(row, "observed_min_rps") >= 3.2 &&
                metric(row, "observed_rss_growth_kib") <= 32768, "Endurance outside policy");
    }
}

Json report_identity(const ReportSpec& spec, const Identity& identity) {
    return {{"schema", 1}, {"source_sha", identity.sha}, {"guest_os", "debian"},
            {"guest_version", identity.version}, {"architecture", "x86_64"}, {"virtualization", "kvm"},
            {"mode", spec.mode}, {"scope", spec.scope}, {"host_os", "ubuntu-24.04"},
            {"host_runner", "github-hosted"}, {"run_id", identity.run}, {"run_attempt", identity.attempt},
            {"cloud_image_sha512", identity.digest}};
}

void validate(const Json& reports, const Identity& identity) {
    require(reports.is_object() && reports.size() == specs.size(), "Wrong or missing reports");
    for (const auto& spec : specs) {
        const auto& report = reports.at(spec.key);
        const auto expected = report_identity(spec, identity);
        for (const auto& [key, value] : expected.items()) {
            require(report.at(key) == value, "Identity mismatch in " + std::string(spec.key) + ": " + key);
        }
        require(count(report, "schema") == 1 && count(report, "guest_vcpus") > 0 &&
                !report.at("guest_kernel").get_ref<const std::string&>().empty(),
                "Missing guest identity: " + std::string(spec.key));
    }

    const auto& first = reports.at("stage1");
    require(first.at("native_build").get<bool>() && first.at("systemd_pid1").get<bool>(), "Infrastructure incomplete");
    if (identity.version == "11") {
        const auto& tools = first.at("tools");
        require(tools.at("glibc") == "glibc 2.31" &&
                tools.at("cmake").get_ref<const std::string&>().starts_with("cmake version ") &&
                tools.at("compiler").get_ref<const std::string&>().starts_with("Debian clang version ") &&
                tools.at("openssl").get_ref<const std::string&>().starts_with("OpenSSL 3."),
                "Bullseye build tool provenance incomplete");
    }
    verify_ctest(reports.at("stage2-release"), 250, release_skips);
    verify_ctest(reports.at("stage2-address"), 150, sanitizer_skips);
    verify_ctest(reports.at("stage2-undefined"), 150, sanitizer_skips);
    const auto& thread = reports.at("stage2-thread");
    verify_ctest(thread, 13, {});
    require(count(thread, "registered") == 13, "Incorrect TSAN selection");
    verify_fuzz(reports.at("stage2-fuzz").at("fuzz"));

    const auto& third = reports.at("stage3");
    verify_ctest(third.at("release_ctest"), 250, release_skips);
    verify_node(third.at("node_tests"), 4);
    verify_browser(third.at("playwright"));
    require(third.at("node_version").get_ref<const std::string&>().starts_with("v24.") &&
            names(third.at("passed_checks")) == integration_checks && names(third.at("webadmin_builds")) == webadmin_builds,
            "Integration coverage incomplete");

    const auto& fourth = reports.at("stage4");
    require(names(fourth.at("passed_checks")) == security_checks && fourth.at("historical_source_sha") == historical_source,
            "Security/recovery coverage incomplete");
    const auto& storage = fourth.at("storage_faults");
    verify_node(storage);
    require(count(storage, "tests") == 4, "Missing storage-fault tests");
    const auto& fifth = fourth.at("stage5");
    require(fifth.at("ncdc_certificate_pins").get<bool>() && !fifth.at("capacity_claim").get<bool>() &&
            !fifth.at("production_approval").get<bool>(), "Invalid Stage V scope");
    verify_node(fifth.at("node_boundary"));
    verify_browser(fifth.at("browser"));
    verify_endurance(fifth.at("endurance"));
}

std::string artifact_name(std::string_view key, const Identity& identity) {
    const auto dash = key.find('-');
    auto name = "debian-" + std::string(key.substr(0, dash)) + '-' + identity.version;
    if (dash != std::string_view::npos) {
        name += '-';
        name += key.substr(dash + 1);
    }
    return name + '-' + identity.run + '-' + identity.attempt;
}

std::string read_json_file(const fs::path& path) {
    constexpr std::size_t max_bytes = 131072;
    require(fs::is_regular_file(fs::symlink_status(path)), "Missing or invalid JSON file: " + path.string());
    std::ifstream input(path, std::ios::binary);
    std::string bytes(max_bytes + 1, '\0');
    input.read(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    require(input.eof() && !input.bad(), "Unreadable or oversized JSON file: " + path.string());
    bytes.resize(static_cast<std::size_t>(input.gcount()));
    // The JSON lexer treats a raw NUL as end of input.
    require(bytes.find('\0') == std::string::npos, "Invalid NUL byte in JSON file: " + path.string());
    return bytes;
}
