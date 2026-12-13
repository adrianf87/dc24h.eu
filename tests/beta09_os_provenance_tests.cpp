#include "beta09_stage_evidence.hpp"
#include "beta_qualification_fixtures.hpp"

using namespace beta_test;

int main(int argc, char** argv) {
    return test_main([&] {
        require(argc == 2, "Expected source root");
        const fs::path root = argv[1];
        const Json hosted{{"GITHUB_ACTIONS", "true"}, {"RUNNER_ENVIRONMENT", "github-hosted"}, {"RUNNER_OS", "Linux"}};
        const ToolchainVersions pinned{"13.3.0", "v22.14.0", "10.9.0", "3.28.3"};
        const auto row = [](std::string_view name) { return std::string(name) + ":amd64\t1.2.3-1ubuntu2\n"; };
        std::string apt;
        for (const auto* name : required_apt) {
            apt += row(name);
        }
        const auto evaluate = [&](std::string_view checkout, std::string_view version, const Json& runner,
                                  std::string_view packages, const ToolchainVersions& versions) {
            return beta09_os_provenance(root, fixture_sha, checkout, fixture_image, version, runner, packages, versions);
        };
        const auto evidence = evaluate(fixture_sha, "24.04", hosted, apt, pinned);
        require(evidence.at("os_image") == fixture_image && evidence.at("selected_public_apt_versions").size() == required_apt.size());
        for (const auto* name : required_apt) {
            require(evidence.at("selected_public_apt_versions").at(name) == "1.2.3-1ubuntu2");
        }
        require(evidence.at("npm_lock_sha256") == file_sha256(root / "webadmin/package-lock.json") &&
                evidence.at("pinned_actions_count") > 0 && evidence.at("fully_reproducible_os_build") == false &&
                evidence.at("owner_release_approval") == false);
        std::set<std::string> ordered;
        for (const auto* name : required_apt) {
            ordered.insert(row(name));
        }
        std::string canonical;
        for (const auto& entry : ordered) {
            canonical += entry;
        }
        require(evidence.at("apt_full_installed_inventory_sha256") == sha256(canonical) &&
                evaluate(fixture_sha, "24.04", hosted, canonical, pinned) == evidence);
        rejects([&] { evaluate(other_sha, "24.04", hosted, apt, pinned); }, "Wrong-head");
        rejects([&] { evaluate(fixture_sha, "22.04", hosted, apt, pinned); }, "wrong Ubuntu");
        auto private_runner = hosted;
        private_runner["RUNNER_ENVIRONMENT"] = "private";
        rejects([&] { evaluate(fixture_sha, "24.04", private_runner, apt, pinned); }, "non-hosted");
        for (auto component : {&ToolchainVersions::compiler, &ToolchainVersions::node,
                               &ToolchainVersions::npm, &ToolchainVersions::cmake}) {
            auto versions = pinned;
            versions.*component = "unknown";
            rejects([&] { evaluate(fixture_sha, "24.04", hosted, apt, versions); }, "version");
        }
        for (const auto& packages : {apt.substr(0, apt.size() - row("ncdc").size()), apt + row("g++"),
                                     apt + "../libssl-dev\t1.0\n", apt + "other\tunstable version\n",
                                     apt + "g++:i386\t1.2.3\n"}) {
            rejects([&] { evaluate(fixture_sha, "24.04", hosted, packages, pinned); });
        }
    });
}
