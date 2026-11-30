#include "ci_fuzz_smoke_policy.hpp"
#include <iostream>

int main(int argc, char** argv) {
    try {
        const auto args = argc == 15 ? ci_tool::arguments(argc, argv,
            {"--root", "--binary", "--corpus", "--sha", "--os-image", "--profile", "--output"}) :
            ci_tool::arguments(argc, argv,
            {"--root", "--binary", "--corpus", "--sha", "--os-image", "--output"});
        const auto& image = args.at("--os-image"), sha = args.at("--sha");
        ci_tool::require(ci_evidence::hosted_ubuntu(image) &&
            ci_evidence::git_head(args.at("--root")) == sha,
            "Only exact-head GitHub-hosted Ubuntu fuzzing is permitted");
        const auto result = ci_fuzz_smoke::run_bounded(args.at("--binary"), args.at("--corpus"));
        const auto profile = args.contains("--profile") ? args.at("--profile") : "adc_parser";
        ci_tool::write_exclusive(args.at("--output"),
            ci_fuzz_smoke::report(sha, image, profile, result));
        std::cout << "Exact-head bounded libFuzzer smoke passed; no production certification\n";
        return 0;
    } catch (const std::exception&) {
        std::cerr << "Bounded Ubuntu fuzz smoke refused; no raw trace exported.\n";
        return 1;
    }
}
