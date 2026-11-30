#include "ci_perf_policy.hpp"

#include <iostream>

namespace {
ci_tool::Json evaluate(const std::string& sha, const std::string& image,
                       const std::string& adc_bytes, const std::string& https_bytes,
                       const ci_tool::Json& summary, const std::string& compiler,
                       const std::string& node, const std::string& lock_digest) {
    using namespace ci_evidence;
    static const std::regex version("[0-9]+\\.[0-9]+(?:\\.[0-9]+)?(?:[.-][A-Za-z0-9.]+)?");
    const auto node_number = node.starts_with('v') ? node.substr(1) : node;
    ci_tool::require(std::regex_match(compiler, version) &&
                     std::regex_match(node_number, version) && hex64(lock_digest),
                     "Missing locked build/dependency identity");
    const auto computed = ci_perf::evaluate(sha, image, ci_tool::Json::parse(adc_bytes),
                                            ci_tool::Json::parse(https_bytes));
    ci_tool::require(summary == computed,
                     "Transport summary does not reproduce raw three-window measurements");
    return {{"schema", 1}, {"source_sha", sha}, {"os_image", image},
        {"build_type", "Release"}, {"compiler_version", compiler},
        {"node_version", node}, {"npm_lock_sha256", lock_digest},
        {"adc_window_input_sha256", sha256(adc_bytes)},
        {"https_window_input_sha256", sha256(https_bytes)},
        {"benchmark_policy_sha256", sha256(ci_perf::policy_json().dump())},
        {"profiles", computed.at("profiles")}, {"failed_requests", 0},
        {"all_three_profiles_recomputed", true},
        {"cross_protocol_throughput_equivalent", false},
        {"production_sla_or_capacity_claim", false}};
}
} // namespace

int main(int argc, char** argv) {
    try {
        const auto args = ci_tool::arguments(argc, argv,
            {"--root", "--sha", "--os-image", "--adc", "--https", "--summary", "--output"});
        const auto& root = args.at("--root");
        const auto& sha = args.at("--sha");
        ci_tool::require(ci_evidence::git_head(root) == sha, "Wrong source head");
        const auto compiler = ci_evidence::command({"g++", "-dumpfullversion", "-dumpversion"});
        const auto node = ci_evidence::command({"node", "--version"});
        ci_tool::require(compiler.code == 0 && node.code == 0, "Missing build toolchain");
        const auto report = evaluate(sha, args.at("--os-image"),
            ci_evidence::read(args.at("--adc")), ci_evidence::read(args.at("--https")),
            ci_evidence::read_json(args.at("--summary")),
            ci_evidence::trim(compiler.output), ci_evidence::trim(node.output),
            ci_evidence::sha256(ci_evidence::read(ci_tool::fs::path(root) / "webadmin/package-lock.json")));
        ci_tool::write_exclusive(args.at("--output"), report);
        std::cout << "Three transport windows reproduced against locked build identity; no SLA\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Transport evidence gate refused: " << error.what() << '\n';
        return 1;
    }
}
