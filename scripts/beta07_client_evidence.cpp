#include "ci_client_policy.hpp"
#include <iostream>

int main(int argc, char** argv) {
    try {
        const auto args = ci_tool::arguments(argc, argv,
            {"--junit", "--sha", "--os-image", "--output"});
        const auto& image = args.at("--os-image"), sha = args.at("--sha");
        ci_tool::require(ci_evidence::hosted_ubuntu(image),
                         "External client evidence requires GitHub-hosted Ubuntu");
        const auto checked = ci_evidence::git_head(ci_tool::fs::current_path());
        ci_tool::require(checked == sha, "Wrong checkout source SHA");
        const auto states = ci_client::collect_tests(ci_evidence::read(args.at("--junit"), 10 * 1024 * 1024));
        const auto report = ci_client::produce(image, sha, checked,
                                               ci_client::verify_ncdc(image), states);
        ci_tool::write_exclusive(args.at("--output"), report);
        std::cout << "Validated pinned ncdc package and " << ci_client::capabilities.size()
                  << " real ADC/ADCS process cases\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Independent ncdc client evidence refused: " << error.what() << '\n';
        return 1;
    }
}
