#pragma once

#include "beta08_github_evidence.hpp"

#include <array>

namespace beta_test {
inline constexpr std::size_t artifact_max_archive = 16 * 1024 * 1024;
inline constexpr std::size_t artifact_max_entry = 256 * 1024;

inline constexpr std::array artifact_apt_packages{"g++", "cmake", "libssl-dev", "libcurl4-openssl-dev",
    "libmariadb-dev", "libgcrypt20-dev", "libutf8proc-dev", "openssl", "ncdc"};

struct ArtifactPolicy {
    std::set<std::string> allowed;
    std::set<std::string> required;
};
ArtifactPolicy artifact_policy(std::string_view name);
void verify_artifact_report(std::string_view name, const Json& report);
Json inspect_artifact(std::string_view bytes, const Json& artifact, std::string_view sha);

using ArtifactDownload = std::function<std::string(std::uint64_t)>;
Json artifact_evidence(const GitHubGet& get, const ArtifactDownload& download, std::string_view sha,
                       std::string_view mode = "pr", std::string_view repository = historical_repository,
                       std::string_view branch = {}, std::uint64_t pr_number = 0);
} // namespace beta_test
