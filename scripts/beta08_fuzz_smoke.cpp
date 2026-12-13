#include "beta_fuzz_smoke.hpp"

using namespace beta_test;

int main(int argc, char** argv) {
    try {
        require(argc == 13 || argc == 15, "Invalid smoke options");
        std::map<std::string_view, std::string> options;
        for (int i = 1; i < argc; i += 2) {
            require(options.emplace(argv[i], argv[i + 1]).second, "Duplicate smoke option");
        }
        const auto& sha = options.at("--sha");
        const auto& image = options.at("--os-image");
        const auto profile = options.contains("--profile") ? options.at("--profile") : "adc_parser";
        require(options.size() == (options.contains("--profile") ? 7 : 6), "Invalid smoke arguments");
        const auto& binary = options.at("--binary");
        const auto& corpus = options.at("--corpus");
        const auto& output = options.at("--output");
        const auto root = options.at("--root");
        const auto input_limit = smoke_input_limit(profile);
        const auto head = trim(checked({"git", "-C", root, "rev-parse", "HEAD"}, 10s));
        const Json env{{"GITHUB_ACTIONS", environment("GITHUB_ACTIONS")}, {"RUNNER_ENVIRONMENT", environment("RUNNER_ENVIRONMENT")},
                       {"RUNNER_OS", environment("RUNNER_OS")}};
        const Json host{{"ID", os_release_value("ID")}, {"VERSION_ID", os_release_value("VERSION_ID")}};
        verify_smoke_runner(image, sha, head, env, host);
        const auto [observed, elapsed] = bounded_smoke(binary, corpus, input_limit);
        save(output, smoke_report(image, sha, profile, input_limit, observed, elapsed));
        std::cout << "Exact-head bounded libFuzzer smoke passed\n";
        return 0;
    } catch (const std::exception&) {
        std::cerr << "Bounded Ubuntu fuzz smoke refused; no raw trace exported.\n";
        return 1;
    }
}
