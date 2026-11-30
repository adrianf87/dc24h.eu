// Offline exact-head production npm advisory gate; never exports raw advisories.
#include "ci_npm_policy.hpp"
#include <iostream>

int main(int argc, char** argv) {
    try {
        const auto args = ci_tool::arguments(argc, argv,
            {"--root", "--sha", "--os-image", "--audit", "--audit-exit", "--output"});
        std::size_t consumed = 0;
        const int audit_exit = std::stoi(args.at("--audit-exit"), &consumed);
        ci_tool::require(consumed == args.at("--audit-exit").size(), "Invalid npm audit exit code");
        const auto result = ci_npm::audit_evaluate(
            ci_evidence::read_json(args.at("--audit"), 4 * 1024 * 1024), args.at("--sha"),
            ci_evidence::git_head(args.at("--root")), args.at("--os-image"), audit_exit);
        ci_tool::write_exclusive(args.at("--output"), result);
        std::cout << "Exact-head production dependency advisory gate passed; no raw advisories exported\n";
        return 0;
    } catch (const std::exception&) {
        std::cerr << "npm production dependency audit refused; private details suppressed\n";
        return 1;
    }
}
