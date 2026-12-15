#include "beta_qualification_fixtures.hpp"

using namespace beta_test;

int main(int argc, char** argv) {
    return test_main([&] {
        require(argc == 2, "Expected repository directory");
        const fs::path root(argv[1]);
        const auto head = trim(checked({"git", "-C", root.string(), "rev-parse", "HEAD"}, 10s));
        const auto data = supply_inventory(root, head, fixture_image, head);
        require(data.at("npm_registry_integrity_entries") > 10 && data.at("npm_direct_dependencies") > 10 &&
                data.at("pinned_actions").size() >= 3 && data.at("production_release_approved") == false,
                "Incomplete public dependency inventory");
        const auto& components = data.at("sbom_components");
        require(data.at("npm_transitive_locked_packages") == components.size(), "Incomplete SBOM components");
        for (const auto& row : components) {
            require(row.size() == 3 && row.contains("package") && row.contains("version") && row.contains("integrity_sha256"),
                    "SBOM component contains unreviewed fields");
        }
        auto rendered = data.dump();
        std::transform(rendered.begin(), rendered.end(), rendered.begin(), [](unsigned char ch) {
            return static_cast<char>(std::tolower(ch));
        });
        require(rendered.find("password") == rendered.npos && rendered.find("registry.npmjs.org") == rendered.npos,
                "Supply inventory contains unredacted fields");
        rejects([&] { (void)supply_inventory(root, head == other_sha ? fixture_sha : other_sha, fixture_image, head); });
        rejects([&] { (void)supply_inventory(root, head, "Debian", head); });

        const TestDirectory temp("dc24h-supply-chain");
        const auto web = temp.path / "webadmin";
        const auto workflows = temp.path / ".github/workflows";
        fs::create_directory(web);
        fs::create_directories(workflows);
        const auto lockfile = web / "package-lock.json";
        fs::copy_file(root / "webadmin/package.json", web / "package.json");
        const auto original = read_file(root / "webadmin/package-lock.json");
        write_private_file(lockfile, original);
        const auto gate = [&](std::string_view image = fixture_image) {
            return supply_inventory(temp.path, head, image, head);
        };
        write_private_file(workflows / "unpinned.yml", "steps:\n  - uses: actions/checkout@v5\n");
        rejects([&] { (void)gate("ubuntu-22.04"); }, "Unpinned");
        fs::remove(workflows / "unpinned.yml");
        write_private_file(workflows / "pinned.yml", "steps:\n  - uses: actions/checkout@" + fixture_sha + "\n");
        // A local reusable workflow shares the exact caller commit.
        // Keep external actions pinned and inspect the callee's own actions.
        const auto caller = workflows / "caller.yml";
        const auto callee = workflows / "callee.yaml";
        const std::string reference = "./.github/workflows/callee.yaml";
        const auto call = [&](const std::string& ref) {
            write_private_file(caller, "jobs:\n  qualify:\n    uses: " + ref + "\n");
        };
        write_private_file(callee, "on: workflow_call\njobs:\n  audit:\n    steps:\n      - uses: actions/checkout@" +
                                  fixture_sha + "\n");
        call(reference);
        const auto reusable = gate();
        require(reusable.at("same_head_workflows") == Json::array({reference}) &&
                reusable.at("pinned_actions") == Json::array({"actions/checkout@" + fixture_sha}),
                "Local workflow must be distinguished from external pinned actions");
        call("./.github/workflows/missing.yml");
        rejects([&] { (void)gate(); }, "Missing or non-regular");
        call(reference + "@main");
        rejects([&] { (void)gate(); }, "Unpinned");
        call("./.github/workflows/../callee.yaml");
        rejects([&] { (void)gate(); }, "Unpinned");
        write_private_file(caller, "steps:\n  - uses: " + reference + "\n");
        rejects([&] { (void)gate(); }, "Unpinned");
        call(reference);
        fs::remove(callee);
        fs::create_symlink(workflows / "pinned.yml", callee);
        rejects([&] { (void)gate(); }, "Missing or non-regular");
        fs::remove(callee);
        write_private_file(callee, "on: workflow_call\njobs:\n  audit:\n    steps:\n      - uses: actions/cache@v4\n");
        rejects([&] { (void)gate(); }, "Unpinned");
        fs::remove(callee);
        fs::remove(caller);
        auto lock = Json::parse(original);
        auto& packages = lock.at("packages");
        for (auto& [name, entry] : packages.items()) {
            if (name.starts_with("node_modules/")) {
                entry.erase("integrity");
                break;
            }
        }
        write_private_file(lockfile, lock.dump());
        rejects([&] { (void)gate(); }, "Missing authenticated npm");
        write_private_file(lockfile, original);
        write_private_file(workflows / "unpinned.yaml", "steps:\n  - uses: actions/cache@v4\n");
        rejects([&] { (void)gate(); }, "Unpinned");
        fs::remove(workflows / "unpinned.yaml");
        lock = Json::parse(original);
        lock["packages"][""]["version"] = "0.6.20";
        write_private_file(lockfile, lock.dump());
        rejects([&] { (void)gate(); }, "Inconsistent npm");
    });
}
