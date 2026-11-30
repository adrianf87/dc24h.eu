// Exact-head Stage I hosted-API manifest structure; never authorizes merge.
#include "ci_stage1_policy.hpp"
#include <iostream>

int main(int argc, char** argv) {
    try {
        const auto args = ci_tool::arguments(argc, argv,
            {"--root", "--manifest", "--output"});
        const auto result = ci_stage1::evaluate(
            ci_evidence::read_json(args.at("--manifest"), 1024 * 1024),
            ci_evidence::git_head(args.at("--root")));
        ci_tool::write_exclusive(args.at("--output"), result);
        std::cout << "Stage 1 exact-head evidence qualified; Stage 2 and merge still require separate approval\n";
        return 0;
    } catch (const std::exception&) {
        std::cerr << "Stage I exact-head qualification refused; NO-GO\n";
        return 2;
    }
}
