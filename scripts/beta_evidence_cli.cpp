#include "beta_evidence.hpp"
#include "beta08_stage_evidence.hpp"
#include "beta09_stage_evidence.hpp"
#include "beta07_ci_deb.hpp"
#include "beta_qualification.hpp"

#include <charconv>

using namespace beta_test;

int main(int argc, char** argv) {
    bool passed = true;
    const auto exit_status = test_main([&] {
        require(argc >= 2 && argc % 2 == 0, "Usage: beta_evidence GATE --option value ...");
        const std::string_view gate(argv[1]);
        std::map<std::string, std::string> options;
        for (int i = 2; i < argc; i += 2) {
            require(options.emplace(argv[i], argv[i + 1]).second, "Duplicate gate option");
        }
        if (gate == "deb-fixture") {
            require(options.size() == (options.contains("--account-admin") ? 5 : 4), "Unexpected package fixture options");
            const auto& variant = options.at("--variant");
            const std::map<std::string, const char*> versions{{"previous", deb::prior_version}, {"legacy", deb::prior_version},
                {"current", deb::current_version}, {"preinst", deb::preinst_version}, {"postinst", deb::postinst_version}};
            const fs::path admin = options.contains("--account-admin") ? options.at("--account-admin") : "";
            const auto package = deb::build(options.at("--binary"), options.at("--destination"), versions.at(variant),
                                            options.at("--sha"), admin, variant == "preinst",
                                            variant == "postinst", variant == "legacy");
            std::cout << package.string() << '\n';
            return;
        }
        if (gate == "sarif") {
            require(options.size() == 1, "Usage: beta_evidence sarif --input DIRECTORY");
            std::vector<fs::path> paths;
            for (const auto& entry : fs::recursive_directory_iterator(options.at("--input"))) {
                if (entry.is_regular_file() && entry.path().extension() == ".sarif") {
                    paths.push_back(entry.path());
                }
            }
            std::sort(paths.begin(), paths.end());
            std::cout << sarif_gate(paths).dump() << '\n';
            return;
        }
        const fs::path output = options.at("--output");
        if (gate == "ci-ctest-selection") {
            require(options.size() == 3, "Expected CTest JUnit, selection and summary paths");
            save(output, ci_ctest_selection_summary(options.at("--junit"), options.at("--selection")));
            return;
        }
        if (gate == "ci-junit-summary" || gate == "ci-timing-summary") {
            const auto save_summary = [&](const Json& report) {
                if (output.has_parent_path()) {
                    std::error_code error;
                    fs::create_directories(output.parent_path(), error);
                    require(!error, "Cannot create CI summary directory");
                }
                save(output, report);
            };
            const auto& sha = options.at("--sha");
            if (gate == "ci-junit-summary") {
                require(options.size() == 4, "Unexpected CI JUnit summary options");
                const auto report = ci_junit_summary(options.at("--junit"), options.at("--suite"), sha);
                save_summary(report);
                passed = report.at("state") == "passed";
                std::cout << report.at("suite").get<std::string>() << ": " << report.at("state").get<std::string>()
                          << " (" << report.at("tests") << " tests, " << report.at("failures") << " failures, "
                          << report.at("skipped") << " skipped)\n";
            } else {
                require(options.size() == 5, "Unexpected CI timing summary options");
                const auto report = ci_timing_summary(options.at("--ctest"), options.at("--browser"), options.at("--os"), sha);
                save_summary(report);
                const auto& ctest = report.at("ctest").at("state").get_ref<const std::string&>();
                const auto& browser = report.at("browser").at("state").get_ref<const std::string&>();
                passed = ctest == "passed" && browser == "passed";
                std::cout << "Ubuntu CI timing summary saved: CTest " << ctest << ", browser " << browser
                          << "; no capacity claim\n";
            }
            return;
        }
        const auto git_head = [](const fs::path& root) {
            return trim(checked({"git", "-C", root.string(), "rev-parse", "HEAD"}, 10s));
        };
        if (gate == "beta07-stage1") {
            require(options.size() == 3, "Expected Stage I root, manifest and output");
            const fs::path manifest = options.at("--manifest");
            require(fs::is_regular_file(manifest) && fs::file_size(manifest) <= 262144,
                    "Missing or oversized Stage I manifest");
            save(output, stage1_completion(Json::parse(read_file(manifest)), git_head(options.at("--root"))));
            return;
        }
        if (gate == "npm-audit" || gate == "beta08-build-chain-audit") {
            try {
                const fs::path root = options.at("--root");
                const auto& sha = options.at("--sha");
                const auto& image = options.at("--os-image");
                const auto head = git_head(root);
                require(hex_string(sha, 40) && sha == head && image == "debian-13", "Invalid npm audit provenance");
                if (gate == "npm-audit") {
                    require(options.size() == 6, "Unexpected npm audit options");
                    const fs::path audit = options.at("--audit");
                    require(fs::is_regular_file(audit) && fs::file_size(audit) <= max_audit_bytes, "Oversized npm audit");
                    const auto& raw_status = options.at("--audit-exit");
                    int status = 0;
                    const auto parsed = std::from_chars(raw_status.data(), raw_status.data() + raw_status.size(), status);
                    require(parsed.ec == std::errc{} && parsed.ptr == raw_status.data() + raw_status.size(), "Invalid audit exit status");
                    save(output, npm_audit(Json::parse(read_file(audit)), sha, head, image, status));
                } else {
                    require(options.size() == 4, "Unexpected build-chain audit options");
                    const auto& lock = root / "webadmin/package-lock.json";
                    const auto& manifest = root / "webadmin/package.json";
                    const auto lock_bytes = read_file(lock);
                    const auto manifest_bytes = read_file(manifest);
                    const auto [audit, status] = collect_full_audit(root, tool("npm"));
                    require(read_file(lock) == lock_bytes && read_file(manifest) == manifest_bytes && git_head(root) == head,
                            "Checkout or npm inputs changed while auditing");
                    save(output, build_chain_audit(audit, sha, head, image, status, lock_bytes, manifest_bytes));
                }
            } catch (const std::exception&) {
                throw std::runtime_error("npm dependency audit refused; private details suppressed.");
            }
            return;
        }
        if (gate == "beta07-candidate") {
            require(options.size() == 4, "Expected candidate root, manifest, reports and output");
            const fs::path root = options.at("--root");
            const fs::path manifest = options.at("--manifest");
            require(fs::is_regular_file(manifest) && fs::file_size(manifest) <= 262144, "Missing or oversized candidate manifest");
            save(output, release_candidate(Json::parse(read_file(manifest)), git_head(root), options.at("--reports"), root));
            std::cout << "Offline beta-0.7.20 evidence consistency verified. Owner acceptance remains required.\n";
            return;
        }
        if (gate == "beta09-candidate") {
            require(options.size() == (options.contains("--github") ? 5 : 4), "Unexpected candidate options");
            const fs::path root = options.at("--root");
            std::optional<Json> github;
            if (options.contains("--github")) {
                github = read_beta09_report(options.at("--github"));
            }
            save(output, beta09_candidate(root, git_head(root), options.at("--reports"), options.at("--hardening"), github));
            std::cout << "Historical beta-0.9.20 candidate consistency verified. Status NO-GO.\n";
            return;
        }
        if (gate == "beta08-candidate") {
            require(options.size() == 4, "Expected candidate root, reports, hardening and output");
            const fs::path root = options.at("--root");
            const auto sha = trim(checked({"git", "-C", root.string(), "rev-parse", "HEAD"}, 10s));
            save(output, beta08_candidate(root, sha, options.at("--reports"), options.at("--hardening")));
            return;
        }
        const auto& sha = options.at("--sha");
        const auto& image = options.at("--os-image");
        if (gate == "beta07-supply-chain") {
            require(options.size() == 4, "Expected supply-chain root, SHA, image and output");
            const fs::path root = options.at("--root");
            save(output, supply_inventory(root, sha, image, git_head(root)));
        } else if (gate == "beta07-ubuntu-perf-matrix") {
            require(options.size() == 5, "Expected performance inputs, SHA, image and output");
            save(output, ubuntu_performance(sha, image, Json::parse(read_file(options.at("--adc-windows"))),
                                            Json::parse(read_file(options.at("--https-report")))));
        } else if (gate == "beta09-os-provenance") {
            require(options.size() == 4 && hosted_image() == image, "Unexpected hosted Ubuntu runner or options");
            const fs::path root = options.at("--root");
            const auto head = git_head(root);
            require(head == sha, "Wrong provenance checkout");
            const auto run = [](std::vector<std::string> args) {
                auto result = checked(std::move(args), 20s);
                require(result.size() <= 1024 * 1024, "Unbounded host provenance process output");
                return result;
            };
            const auto apt = run({"dpkg-query", "-W", "--showformat=${binary:Package}\\t${Version}\\n"});
            const auto cmake = run({"cmake", "--version"});
            constexpr std::string_view prefix = "cmake version ";
            require(cmake.starts_with(prefix), "Unexpected CMake version output");
            const ToolchainVersions versions{trim(run({"g++", "-dumpfullversion", "-dumpversion"})),
                trim(run({"node", "--version"})), trim(run({"npm", "--version"})),
                cmake.substr(prefix.size(), cmake.find('\n') - prefix.size())};
            const Json runner{{"GITHUB_ACTIONS", environment("GITHUB_ACTIONS")},
                {"RUNNER_ENVIRONMENT", environment("RUNNER_ENVIRONMENT")}, {"RUNNER_OS", environment("RUNNER_OS")}};
            save(output, beta09_os_provenance(root, sha, head, image, os_release_value("VERSION_ID"), runner, apt, versions));
        } else if (gate == "beta09-security-envelope") {
            require(options.size() == 9 && git_head(options.at("--root")) == sha, "Wrong envelope checkout or options");
            const auto report = [&](const char* option) { return read_beta09_report(options.at(option)); };
            save(output, beta09_security_envelope(sha, image, report("--adc"), report("--https"),
                report("--transport"), report("--fault"), report("--provenance")));
        } else if (gate == "beta09-stage1") {
            require(options.size() == 6 && hosted_image() == image, "Unexpected Stage I runner or options");
            require(git_head(options.at("--root")) == sha, "Wrong Stage I checkout");
            const auto report = beta09_stage1(options.at("--junit"), read_beta09_report(options.at("--ncdc-report")), sha, image);
            if (output.has_parent_path()) {
                fs::create_directories(output.parent_path());
            }
            save(output, report);
        } else if (gate == "beta09-stage3") {
            require(options.size() == 5, "Unexpected Stage III options");
            save(output, beta09_stage3(options.at("--dpkg"), options.at("--systemd-node"), sha, image));
        } else if (gate == "ci-provenance") {
            require(options.size() == 5 && hosted_image() == image, "Unexpected CI suite or runner");
            const fs::path summary = options.at("--summary");
            require(fs::is_regular_file(summary) && fs::file_size(summary) <= 8192,
                    "Missing or oversized redacted CI summary");
            const auto report = ci_provenance(Json::parse(read_file(summary)), sha, options.at("--suite"), image,
                                              environment("RUNNER_ENVIRONMENT"), os_release_value("VERSION_ID"));
            if (output.has_parent_path()) {
                fs::create_directories(output.parent_path());
            }
            save(output, report);
            std::cout << "Verified hosted Ubuntu CI suite: " << options.at("--suite") << '\n';
        } else if (gate == "bounded-faults") {
            require(options.size() == 4, "Unexpected bounded fault options");
            save(output, bounded_faults(options.at("--junit"), sha, image));
        } else if (gate == "integrated-chaos") {
            require(options.size() == 5, "Unexpected integrated chaos options");
            save(output, integrated_chaos(options.at("--evidence-dir"), options.at("--junit"), sha, image));
        } else if (gate == "beta08-stage1") {
            require(options.size() == 6 && hosted_image() == image, "Unexpected Stage I runner or options");
            const auto head = trim(checked({"git", "-C", options.at("--root"), "rev-parse", "HEAD"}, 10s));
            require(head == sha, "Wrong Stage I checkout");
            const auto previous = Json::parse(read_file(options.at("--ncdc-report")));
            if (output.has_parent_path()) {
                fs::create_directories(output.parent_path());
            }
            save(output, beta08_stage1(options.at("--junit"), previous, sha, image));
        } else if (gate == "beta08-stage2") {
            require(options.size() == 6, "Unexpected Stage II options");
            const auto report = [&](const char* option) {
                const fs::path path = options.at(option);
                require(fs::is_regular_file(path) && fs::file_size(path) <= 65536, "Missing or oversized Stage II JSON");
                return Json::parse(read_file(path));
            };
            save(output, beta08_stage2(report("--restore"), report("--auth"), options.at("--browser"), sha, image));
        } else if (gate == "beta08-transport") {
            require(options.size() == 7, "Unexpected transport options");
            const fs::path root = options.at("--root");
            const auto head = trim(checked({"git", "-C", root.string(), "rev-parse", "HEAD"}, 10s));
            require(head == sha, "Wrong transport checkout");
            const auto compiler = trim(checked({"g++", "-dumpfullversion", "-dumpversion"}, 10s));
            const auto node = trim(checked({"node", "--version"}, 10s));
            save(output, beta08_transport(sha, image, read_file(options.at("--adc")), read_file(options.at("--https")),
                Json::parse(read_file(options.at("--summary"))), compiler, node, file_sha256(root / "webadmin/package-lock.json")));
        } else if (gate == "client") {
            require(options.size() == 5 && hosted_image() == image, "Unexpected client evidence runner");
            const auto checkout = trim(checked({"git", "-C", options.at("--source"), "rev-parse", "HEAD"}));
            require(hex_string(sha, 40) && checkout == sha, "Wrong-head or invalid source SHA");
            const auto& version = client_pins.at(image);
            require(trim(checked({"dpkg-query", "-W", "-f=${Version}", "ncdc"})) == version,
                    "ncdc version drift");
            require(trim(checked({"dpkg", "--verify", "ncdc"})).empty(), "Installed ncdc package was modified");
            const auto executable = fs::canonical("/usr/bin/ncdc");
            require(fs::is_regular_file(executable) && executable.string().starts_with("/usr/"),
                    "Unexpected installed client path");
            std::istringstream apt(checked({"apt-cache", "show", "--no-all-versions", "ncdc=" + version}));
            std::string digest;
            for (std::string line; std::getline(apt, line);) {
                if (line.starts_with("SHA256: ") && hex_string(std::string_view(line).substr(8), 64)) {
                    require(digest.empty(), "Ambiguous authenticated apt SHA-256");
                    digest = line.substr(8);
                }
            }
            require(!digest.empty(), "Missing authenticated apt SHA-256");
            const TestDirectory download("dc24h-ncdc-package");
            checked({"apt-get", "download", "ncdc=" + version}, 45s, download.path);
            fs::path package;
            for (const auto& entry : fs::directory_iterator(download.path)) {
                if (entry.is_regular_file() && entry.path().filename().string().starts_with("ncdc_") &&
                    entry.path().extension() == ".deb") {
                    require(package.empty(), "Ambiguous downloaded ncdc package");
                    package = entry.path();
                }
            }
            require(!package.empty() && file_sha256(package) == digest, "ncdc package digest does not match apt index");
            const Json client{{"package", "ncdc"}, {"version", version}, {"package_sha256", digest},
                              {"executable_sha256", file_sha256(executable)}};
            const auto report = client_evidence(client, client_tests(options.at("--junit")), image, sha, checkout);
            if (output.has_parent_path()) {
                fs::create_directories(output.parent_path());
            }
            save(output, report);
        } else {
            require(false, "Unknown evidence gate");
        }
    });
    return exit_status == 0 && passed ? 0 : 1;
}
