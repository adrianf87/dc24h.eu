#include "beta09_fuzz_envelope.hpp"

#include <cmath>
#include <limits>

namespace beta_test {
Json fuzz_envelope(std::string_view sha, std::string_view image, const Json& records) {
    require(hex_string(sha, 40) && ubuntu_image(image) && records.is_object() &&
            records.size() == fuzz_profiles.size(), "Wrong source or missing independent fuzz profile");
    std::uint64_t total = 0;
    for (const auto* profile : fuzz_profiles) {
        const auto& report = member(records, profile);
        const auto& requested = member(report, "requested_runs");
        const auto& observed = member(report, "observed_runs");
        const auto& duration = member(report, "elapsed_seconds");
        require(member(report, "schema") == 1 && member(report, "source_sha") == sha &&
                member(report, "os_image") == image && member(report, "fuzzer_profile") == profile &&
                member(report, "compiler") == "clang-libfuzzer" && requested.is_number_integer() &&
                requested == smoke_runs && observed.is_number_integer() && observed >= smoke_runs &&
                member(report, "seed") == smoke_seed && member(report, "input_max_bytes") == smoke_input_limit(profile) &&
                member(report, "rss_limit_mib") == 512 && member(report, "timeout_per_input_seconds") == 5 &&
                duration.is_number() && std::isfinite(duration.get<double>()) && duration > 0 &&
                duration <= smoke_timeout.count() && member(report, "bounded_diagnostic_bytes") == smoke_log_limit &&
                member(report, "ephemeral_corpus_and_crash_artifacts") == true && member(report, "sanitizer_findings") == 0 &&
                member(report, "all_required_fuzz_checks_passed") == true && member(report, "raw_traces_uploaded") == false &&
                member(report, "production_security_certified") == false, "Missing, altered or unbounded Clang/ASan fuzz report");
        const auto runs = observed.get<std::uint64_t>();
        require(runs <= std::numeric_limits<std::uint64_t>::max() - total, "Unbounded observed run count");
        total += runs;
    }
    return {{"schema", 1}, {"source_sha", sha}, {"os_image", image}, {"distinct_fuzzer_profiles", fuzz_profiles},
            {"required_runs", smoke_runs * fuzz_profiles.size()}, {"observed_runs", total}, {"sanitizer_findings", 0},
            {"both_required_fuzz_checks_passed", true}, {"independent_production_security_certification", false},
            {"raw_inputs_exported", false}};
}
} // namespace beta_test
