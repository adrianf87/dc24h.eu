// OWNER-only, hosted external-qualification guard. No network or service effects.
#include "ci_tool_common.hpp"

#include <cstdlib>
#include <iostream>

namespace {
std::string env(const char* name) {
    const char* value = std::getenv(name);
    return value == nullptr ? "" : value;
}

std::string guard() {
    const auto phase = env("PREMERGE_PHASE");
    const auto sha = env("PREMERGE_CANDIDATE_SHA");
    const auto ref = env("GITHUB_REF");
    ci_tool::require(env("GITHUB_EVENT_NAME") == "workflow_dispatch" &&
        env("GITHUB_REPOSITORY") == "adrianf87/dc24h.eu" &&
        env("GITHUB_ACTOR") == "adrianf87" &&
        env("GITHUB_TRIGGERING_ACTOR") == "adrianf87" &&
        ref.starts_with("refs/heads/") && ref.size() > 11 &&
        ref.find('\n') == std::string::npos && ref.find('\r') == std::string::npos &&
        env("RUNNER_ENVIRONMENT") == "github-hosted" &&
        env("OWNER_CONFIRMATION") == "RUN_STAGE3_UBUNTU2204_EXTERNAL_ONLY" &&
        env("PRODUCTION_RESTARTS_ACK") == "false" &&
        (phase == "none" || phase == "before" || phase == "after") &&
        ci_tool::valid_sha(sha) && sha == env("GITHUB_SHA"),
        "Stage III external Ubuntu 22.04 OWNER/ref/SHA/runner guard failed");
    return phase;
}
} // namespace

int main(int argc, char**) {
    try {
        ci_tool::require(argc == 1, "Unexpected guard arguments");
        std::cout << "STAGE3_PREMERGE_EXTERNAL_GUARD_PASS phase=" << guard() << '\n';
        return 0;
    } catch (const std::exception&) {
        std::cerr << "STAGE3_PREMERGE_EXTERNAL_GUARD_FAIL: invalid OWNER/ref/SHA/runner context\n";
        return 2;
    }
}
