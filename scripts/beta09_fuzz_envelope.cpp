// Strict hosted Clang/ASan two-profile fuzz envelope; no raw crash artifacts.
#include "ci_evidence_policy.hpp"
#include <iostream>

namespace {
using ci_evidence::Json;
constexpr std::array profiles{"adc_parser", "adc_fragments"};
constexpr int runs = 1024, seed = 424242, maximum_seconds = 180, maximum_log = 1048576;

Json evaluate(const std::string& sha, const Json& records, const std::string& image) {
    using namespace ci_evidence;
    ci_tool::require(ci_tool::valid_sha(sha) && ci_tool::ubuntu_image(image) &&
                     records.is_object() && records.size() == 2 &&
                     records.contains(profiles[0]) && records.contains(profiles[1]),
                     "Wrong source or missing independent fuzz profile");
    std::int64_t observed = 0;
    for (const char* name : profiles) {
        const auto record = records.at(name);
        ci_tool::require(record.is_object() && get(record, "schema") == 1 &&
            get(record, "source_sha") == sha && get(record, "os_image") == image &&
            get(record, "fuzzer_profile") == name &&
            get(record, "compiler") == "clang-libfuzzer" &&
            integer(get(record, "requested_runs")) && get(record, "requested_runs") == runs &&
            integer(get(record, "observed_runs"), runs) &&
            get(record, "seed") == seed && get(record, "input_max_bytes") == 4096 &&
            get(record, "rss_limit_mib") == 512 &&
            get(record, "timeout_per_input_seconds") == 5 &&
            numeric(get(record, "elapsed_seconds"), std::numeric_limits<double>::min(), maximum_seconds) &&
            get(record, "bounded_diagnostic_bytes") == maximum_log &&
            boolean(record, "ephemeral_corpus_and_crash_artifacts", true) &&
            get(record, "sanitizer_findings") == 0 &&
            boolean(record, "all_required_fuzz_checks_passed", true) &&
            boolean(record, "raw_traces_uploaded", false) &&
            boolean(record, "production_security_certified", false),
            "Missing, skipped, altered or unbounded Clang/ASan fuzz report");
        observed += get(record, "observed_runs").get<std::int64_t>();
    }
    return {{"schema", 1}, {"source_sha", sha}, {"os_image", image},
        {"distinct_fuzzer_profiles", profiles}, {"required_runs", runs * profiles.size()},
        {"observed_runs", observed}, {"sanitizer_findings", 0},
        {"both_required_fuzz_checks_passed", true},
        {"independent_production_security_certification", false}, {"raw_inputs_exported", false}};
}
} // namespace

int main(int argc, char** argv) {
    try {
        const auto args = ci_tool::arguments(argc, argv,
            {"--root", "--sha", "--os-image", "--parser-report", "--fragments-report", "--output"});
        const auto& image = args.at("--os-image");
        ci_tool::require(ci_evidence::hosted_ubuntu(image) &&
                         ci_evidence::git_head(args.at("--root")) == args.at("--sha"),
                         "Requires approved GitHub-hosted Ubuntu and exact checkout");
        Json records = {{"adc_parser", ci_evidence::read_json(args.at("--parser-report"), 8192)},
                        {"adc_fragments", ci_evidence::read_json(args.at("--fragments-report"), 8192)}};
        ci_tool::write_exclusive(args.at("--output"), evaluate(args.at("--sha"), records, image));
        std::cout << "2048 combined hosted Clang/ASan fuzz runs qualified without raw crash artifacts\n";
        return 0;
    } catch (const std::exception&) {
        std::cerr << "Two-profile bounded parser fuzz evidence incomplete; NO-GO\n";
        return 1;
    }
}
