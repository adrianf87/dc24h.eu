#include "ci_client_policy.hpp"
#include <iostream>

int main(int argc, char** argv) {
    try {
        const auto args = ci_tool::arguments(argc, argv,
            {"--junit", "--ncdc-report", "--sha", "--os-image", "--output"});
        const auto& image = args.at("--os-image"), sha = args.at("--sha");
        ci_tool::require(ci_evidence::hosted_ubuntu(image) &&
                         ci_evidence::git_head(ci_tool::fs::current_path()) == sha,
                         "Wrong GitHub-hosted Ubuntu or checked-out source head");
        const auto result = ci_client::verify09(ci_evidence::read(args.at("--junit"), 10 * 1024 * 1024),
            ci_evidence::read_json(args.at("--ncdc-report"), 256 * 1024), sha, image);
        ci_tool::write_exclusive(args.at("--output"), result);
        std::cout << "beta-0.9 Stage I process evidence recorded; second-client qualification still pending\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Beta-0.9 Stage I evidence refused: " << error.what() << '\n';
        return 1;
    }
}
