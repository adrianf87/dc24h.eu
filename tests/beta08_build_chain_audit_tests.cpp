#include "beta_qualification_fixtures.hpp"

using namespace beta_test;

int main() {
    return test_main([] {
        const auto example = npm_example();
        const Json manifest{{"name", "test-package"}, {"version", "0.9.20"}, {"engines", {{"node", ">=22"}}},
            {"dependencies", {{"runtime", "1.0.0"}}}, {"devDependencies", {{"ci-build-tool", "2.0.0"}}}};
        const auto package = manifest.dump();
        const auto integrity = "sha512-" + std::string(44, 'a');
        const Json lock = {{"name", manifest.at("name")}, {"version", manifest.at("version")}, {"lockfileVersion", 3},
            {"requires", true}, {"packages", {{"", manifest},
                {"node_modules/runtime", {{"version", "1.0.0"}, {"integrity", integrity},
                    {"resolved", "https://registry.npmjs.org/runtime/-/runtime-1.0.0.tgz"}}},
                {"node_modules/ci-build-tool", {{"version", "2.0.0"}, {"dev", true}, {"integrity", integrity},
                    {"resolved", "https://registry.npmjs.org/ci-build-tool/-/ci-build-tool-2.0.0.tgz"}}}}}};
        const auto lock_bytes = lock.dump();
        const auto evaluate = [&](const Json& report, std::string_view checkout, int status, std::string_view content) {
            return build_chain_audit(report, fixture_sha, checkout, audit_image, status, content, package);
        };
        const auto report = evaluate(example, fixture_sha, 0, lock_bytes);
        require(report.at("runtime_and_build_chain_audited") == true && report.at("scope_enforced_by_invoking_npm") == true &&
                report.at("dependency_exceptions") == Json::array() && report.at("raw_advisories_exported") == false &&
                report.dump().find("private-do-not-log") == std::string::npos, "Raw audit content escaped redaction");

        auto high = example;
        high["metadata"]["vulnerabilities"]["high"] = 1;
        high["metadata"]["vulnerabilities"]["moderate"] = 0;
        high["vulnerabilities"]["synthetic-pkg"]["severity"] = "high";
        rejects([&] { (void)evaluate(high, fixture_sha, 1, lock_bytes); });
        rejects([&] { (void)evaluate(high, fixture_sha, 0, lock_bytes); });
        rejects([&] { (void)evaluate(example, other_sha, 0, lock_bytes); });
        rejects([&] { (void)evaluate(example, fixture_sha, 0, ""); });
        rejects([&] { (void)evaluate(example, fixture_sha, 0, R"({"packages":{"node_modules/runtime":{}}})"); });

        require(hex_string(locked_npm_manifest(package, lock_bytes), 64), "Expected exact SHA-256 lock identity");
        auto tampered = manifest;
        tampered["dependencies"]["runtime"] = "^1.0.0";
        rejects([&] { (void)locked_npm_manifest(tampered.dump(), lock_bytes); });
        tampered = lock;
        tampered["packages"]["node_modules/runtime"]["resolved"] = "http://outside.example/pkg.tgz";
        rejects([&] { (void)locked_npm_manifest(package, tampered.dump()); });
        tampered = lock;
        tampered["packages"]["node_modules/ci-build-tool"]["integrity"] = "";
        rejects([&] { (void)locked_npm_manifest(package, tampered.dump()); });

        const TestDirectory temp("dc24h-npm-audit");
        const auto web = temp.path / "webadmin";
        fs::create_directory(web);
        const auto fake = temp.path / "npm";
        write_private_file(web / "synthetic-audit.json", example.dump());
        write_private_file(fake, "#!/bin/sh\n"
            "test \"$#\" -eq 5 && test \"$*\" = 'audit --include=dev --include=prod --audit-level=high --json' || exit 80\n"
            "test \"$(ulimit -f)\" -le " + std::to_string(max_audit_bytes / 512) + " || exit 81\n"
            "echo 'private synthetic diagnostic' >&2\ncat synthetic-audit.json\n");
        fs::permissions(fake, fs::perms::owner_all);
        const auto [raw, status] = collect_full_audit(temp.path, fake);
        require(status == 0 && raw == example, "Npm audit scope, private output, or working directory changed");
        write_private_file(fake, "#!/bin/sh\nhead -c 4194305 /dev/zero\n");
        fs::permissions(fake, fs::perms::owner_all);
        rejects([&] { (void)collect_full_audit(temp.path, fake); }, "oversized");
    });
}
