// Exact-head redacted CI provenance guard, not a signed host attestation.
#include "ci_provenance.hpp"

#include <cstdlib>
#include <iostream>
#include <sstream>

namespace {
std::string env(const char* key) {
    const char* value = std::getenv(key);
    return value == nullptr ? "" : value;
}

std::string os_release(const std::string& key) {
    const auto content = ci_tool::read_file("/etc/os-release", 8192);
    std::istringstream stream(content);
    std::string line;
    while (std::getline(stream, line)) {
        if (!line.starts_with(key + "=")) continue;
        auto value = line.substr(key.size() + 1);
        if (value.size() >= 2 && ((value.front() == '"' && value.back() == '"') ||
                                  (value.front() == '\'' && value.back() == '\'')))
            value = value.substr(1, value.size() - 2);
        return value;
    }
    return {};
}
} // namespace

int main(int argc, char** argv) {
    try {
        const auto args = ci_tool::arguments(argc, argv,
            {"--summary", "--output", "--sha", "--suite", "--os-image"});
        ci_tool::require(env("GITHUB_ACTIONS") == "true" && env("RUNNER_OS") == "Linux" &&
                         env("RUNNER_ENVIRONMENT") == "github-hosted" &&
                         os_release("ID") == "ubuntu", "This gate requires GitHub-hosted Ubuntu");
        const auto checked = ci_provenance::validate(ci_tool::read_json(args.at("--summary"), 8192),
            args.at("--sha"), args.at("--suite"), args.at("--os-image"),
            env("RUNNER_ENVIRONMENT"), os_release("VERSION_ID"));
        ci_tool::write_exclusive(args.at("--output"), checked);
        std::cout << "Verified hosted Ubuntu CI suite: " << args.at("--suite") << '\n';
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Unverifiable CI evidence: " << error.what() << '\n';
        return 2;
    }
}
