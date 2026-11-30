#include "ci_npm_policy.hpp"

#include <iostream>

int main(int argc, char** argv) {
    try {
        const auto args = ci_tool::arguments(argc, argv,
            {"--root", "--sha", "--os-image", "--output"});
        const ci_tool::fs::path root = args.at("--root");
        const auto& sha = args.at("--sha");
        ci_tool::require(ci_evidence::git_head(root) == sha, "Wrong checkout source SHA");
        // The invocation is intentionally owned by this program. A caller-supplied,
        // production-only audit report cannot pass for a full dependency audit.
        const auto run = ci_evidence::command({"npm", "audit", "--include=dev", "--include=prod",
            "--audit-level=high", "--json"}, root / "webadmin", 180, 4 * 1024 * 1024 - 1);
        ci_tool::require(!run.output.empty(), "Missing full-dependency npm audit");
        const auto report = ci_npm::build_evaluate(ci_tool::Json::parse(run.output), sha, sha,
            args.at("--os-image"), run.code,
            ci_evidence::read(root / "webadmin/package-lock.json"),
            ci_evidence::read(root / "webadmin/package.json"));
        ci_tool::write_exclusive(args.at("--output"), report);
        std::cout << "Runtime and build-chain npm advisories reviewed at exact head; no release authorization\n";
        return 0;
    } catch (const std::exception&) {
        std::cerr << "Full npm build-chain advisory gate refused; raw details suppressed.\n";
        return 1;
    }
}
