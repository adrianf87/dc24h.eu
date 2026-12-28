#include "beta09_stage_evidence.hpp"
#include "beta_qualification_fixtures.hpp"

#include <limits>

using namespace beta_test;

namespace {

void write(const fs::path& path, const Json& value) {
    write_private_file(path, value.dump());
}

struct CandidateFixture {
    explicit CandidateFixture(const fs::path& root)
        : source(root / "source"), reports(root / "reports"), hardening(root / "hardening") {
        const std::map<std::string, std::string> metadata{
            {"CMakeLists.txt", "project(dc24h VERSION 0.9.20 LANGUAGES CXX)\nset(DC24H_VERSION \"beta-0.9.20\")"},
            {"webadmin/src/lib/status.ts", "WEBADMIN_VERSION = \"beta-0.9.20\""},
            {"webadmin/tests/remote-incident-journal.test.ts", "version: \"beta-0.9.20\""},
            {"README.md", "Current development version: beta-0.9.20"},
            {"doc/README.md", "Current development version: beta-0.9.20"},
            {"webadmin/README.md", "beta-0.9.20"},
            {"CHANGELOG.md", "beta-0.9.17–beta-0.9.20"},
            {"doc/us/BETA_0.9_STAGE_V.md", "NO-GO"},
            {"doc/pl/BETA_0.9_STAGE_V.md", "NO-GO"}
        };
        for (const auto& [name, content] : metadata) {
            fs::create_directories((source / name).parent_path());
            write_private_file(source / name, content);
        }
        const Json package{{"name", "dc24h-webadmin"}, {"version", "0.9.20"},
            {"dependencies", {{"runtime", "1.0.0"}}}, {"devDependencies", {{"build", "2.0.0"}}}};
        const auto dependency = [](const std::string& name, const std::string& version) {
            return Json{{"version", version},
                {"resolved", "https://registry.npmjs.org/" + name + "/-/" + name + "-" + version + ".tgz"},
                {"integrity", "sha512-" + std::string(44, 'a')}};
        };
        auto dev = dependency("build", "2.0.0");
        dev["dev"] = true;
        const Json lock{{"name", package.at("name")}, {"version", package.at("version")}, {"lockfileVersion", 3},
            {"requires", true}, {"packages", {{"", package}, {"node_modules/runtime", dependency("runtime", "1.0.0")},
                                               {"node_modules/build", dev}}}};
        write(source / "webadmin/package.json", package);
        write(source / "webadmin/package-lock.json", lock);
        const auto locksha = file_sha256(source / "webadmin/package-lock.json");
        Json profiles = Json::object();
        for (const auto& policy : transport_policies) {
            profiles[policy.profile] = {{"windows", 3}, {"samples", 3 * policy.requests}, {"failed_requests", 0},
                {"ci_regression_envelope_passed", true}, {"max_observed_p99_ms", 10},
                {"min_success_rps", 8.0}, {"max_cpu_percent_one_core", 10}, {"rss_growth_kib", 1024}};
        }
        const std::string apt_digest(64, 'c');
        Json apt = Json::object(), stage3 = Json::object(), node = Json::object();
        for (const auto* name : required_apt) {
            apt[name] = "1.0";
        }
        apt.erase("libcurl4-openssl-dev");
        for (const auto* flag : stage3_proofs) {
            stage3[flag] = true;
        }
        stage3["production_deployment_or_rollback_proven"] = false;
        for (const auto* flag : node_proofs) {
            node[flag] = true;
        }
        node["production_service_changed"] = false;
        const Json toolchain{{"npm_lock_sha256", locksha}, {"compiler_version", "13.3.0"}, {"node_version", "v22.14.0"}};
        auto provenance = toolchain;
        provenance.update(Json{{"runner_environment", "github-hosted"}, {"fully_reproducible_os_build", false},
            {"apt_repository_snapshot_immutable", false}, {"selected_public_apt_versions", apt},
            {"apt_full_installed_inventory_sha256", apt_digest}});
        auto transport = toolchain;
        transport["profiles"] = profiles;
        auto envelope = toolchain;
        envelope.update(Json{{"apt_full_installed_inventory_sha256", apt_digest},
            {"profiles", profiles}, {"within_profile_regression_envelope_passed", true}, {"all_required_faults_bounded", true},
            {"across_protocol_capacity_equivalence", false}, {"production_sla_or_capacity_approved", false}});
        const Json audit{{"npm_lock_sha256", locksha}, {"runtime_and_build_chain_audited", true},
            {"scope_enforced_by_invoking_npm", true}, {"unreviewed_high_or_critical", 0},
            {"dependency_exceptions", Json::array()}, {"raw_advisories_exported", false}};
        for (const auto* image : ubuntu_images) {
            const auto directory = reports / image;
            fs::create_directories(directory);
            for (const auto& [name, fields] : {std::pair{"beta09-os-provenance.json", provenance},
                     std::pair{"beta08-transport-evidence.json", transport}, std::pair{"beta09-security-envelope.json", envelope},
                     std::pair{"beta08-build-chain-audit.json", audit}, std::pair{"beta09-stage3-gate.json", stage3},
                     std::pair{"beta09-systemd-node.json", node}}) {
                auto document = fields;
                document.update(identity(image));
                write(directory / name, document);
            }
        }
        const auto directory = hardening / fixture_image;
        fs::create_directories(directory);
        auto tsan = identity(fixture_image);
        tsan.update(Json{{"result", "passed"}, {"suite", "beta08-tsan"}, {"tests", 8}});
        write(directory / "tsan-provenance.json", tsan);
        auto fuzz = identity(fixture_image);
        fuzz.update(Json{{"both_required_fuzz_checks_passed", true}, {"distinct_fuzzer_profiles", {"adc_parser", "adc_fragments"}},
            {"required_runs", 2048}, {"observed_runs", 2048}, {"sanitizer_findings", 0}, {"raw_inputs_exported", false}});
        write(directory / "beta09-fuzz-envelope.json", fuzz);
    }

    static Json identity(std::string_view image) {
        return {{"schema", 1}, {"source_sha", fixture_sha}, {"os_image", image}};
    }

    Json evaluate(const Json& github = nullptr) const {
        return beta09_candidate(source, fixture_sha, reports, hardening, std::make_optional(github));
    }

    const fs::path source;
    const fs::path reports;
    const fs::path hardening;
};

Json github_evidence(const CandidateFixture& fixture, const char* mode, const char* branch) {
    Json runs = Json::object();
    int id = 0;
    for (const auto* workflow : {"build.yml", "stage4-ubuntu-vm-validation.yml", "beta07-codeql.yml",
                                 "beta08-hardening.yml", "beta09-stage4-storage.yml"}) {
        runs[workflow] = {{"id", ++id}, {"attempt", 1}};
    }
    Json hashes = Json::object();
    for (const std::string image : ubuntu_images) {
        const auto directory = fixture.reports / image;
        for (const auto& entry : fs::directory_iterator(directory)) {
            const auto name = entry.path().filename().string();
            const auto archive = name == "beta08-build-chain-audit.json" ? "beta08-build-audit-" + image + "-1-1"
                : "stage4-ubuntu-vm-" + image + "-2-1";
            hashes[archive][name] = file_sha256(entry.path());
        }
        for (const auto& archive : {"cpp-" + image + "-Debug-1-1", "cpp-" + image + "-Release-1-1",
                                    "beta07-npm-audit-" + image + "-1-1"}) {
            hashes[archive] = Json::object();
        }
    }
    const auto hardening = fixture.hardening / fixture_image;
    hashes["tsan-evidence-4-1"]["tsan-provenance.json"] = file_sha256(hardening / "tsan-provenance.json");
    hashes["fuzz-evidence-4-1"]["beta09-fuzz-envelope.json"] = file_sha256(hardening / "beta09-fuzz-envelope.json");
    hashes["sanitizer-address-1-1"] = Json::object();
    hashes["sanitizer-undefined-1-1"] = Json::object();
    return {{"source_sha", fixture_sha}, {"mode", mode}, {"branch", branch}, {"repository", "adrianf87/dc24h.eu-high-starter"},
        {"github_api_metadata_verified", true}, {"artifact_sha256_independently_verified", true},
        {"downloaded_artifact_count", 19}, {"raw_credentials_exported", false}, {"production_deployment_authorized", false},
        {"workflow_run_ids", runs}, {"owner_release_approval", false}, {"merge_authorized", false}, {"report_sha256", hashes}};
}

void require_no_go(const Json& result, bool hashed) {
    require(result.at("status") == "NO-GO" && result.at("merge_authorized") == false &&
            result.at("owner_release_approval") == false && result.at("production_deployment_authorized") == false &&
            result.at("independently_hashed_artifact_evidence_present") == hashed &&
            result.at("final_github_authenticity_required") == !hashed && result.at("locally_consistent_sanitized_reports") == 20);
}

} // namespace

int main() {
    return test_main([] {
        const TestDirectory directory("beta09-candidate");
        const CandidateFixture fixture(directory.path);
        require_no_go(fixture.evaluate(), false);
        rejects([&] { beta09_candidate(fixture.source, other_sha, fixture.reports, fixture.hardening); }, "Wrong-head");
        for (const auto& [mode, branch] : {std::pair{"pr", "beta-0.9.x-stage-full"},
                 std::pair{"fix-pass", "beta-0.9.x-stage-full-fix-pass"}, std::pair{"main", "main"}}) {
            auto github = github_evidence(fixture, mode, branch);
            require_no_go(fixture.evaluate(github), true);
            github["workflow_run_ids"].erase("beta09-stage4-storage.yml");
            rejects([&] { fixture.evaluate(github); }, "GitHub");
        }
        const Json invalid_github{{"branch", "beta-0.9.x-stage-full-fix-pass"}, {"mode", "fix-pass"},
            {"source_sha", other_sha}, {"repository", "adrianf87/dc24h.eu-twilight"},
            {"github_api_metadata_verified", false}, {"artifact_sha256_independently_verified", false},
            {"owner_release_approval", true}, {"merge_authorized", true}, {"production_deployment_authorized", true}};
        for (const auto& [field, value] : invalid_github.items()) {
            auto github = github_evidence(fixture, "main", "main");
            github[field] = value;
            rejects([&] { fixture.evaluate(github); }, "GitHub");
        }
        auto github = github_evidence(fixture, "main", "main");
        github["workflow_run_ids"]["build.yml"]["attempt"] = 0;
        rejects([&] { fixture.evaluate(github); }, "GitHub");
        github["workflow_run_ids"]["build.yml"]["attempt"] = 2;
        rejects([&] { fixture.evaluate(github); }, "exact GitHub artifact attempt");
        const auto ubuntu = fixture.reports / "ubuntu-22.04";
        const auto audit_path = ubuntu / "beta08-build-chain-audit.json";
        const auto audit = read_beta09_report(audit_path);
        github = github_evidence(fixture, "main", "main");
        write_private_file(audit_path, audit.dump() + '\n');
        require_no_go(fixture.evaluate(), false);
        rejects([&] { fixture.evaluate(github); }, "differs from independently verified GitHub ZIP entry");
        write(audit_path, audit);
        github.erase("report_sha256");
        rejects([&] { fixture.evaluate(github); }, "GitHub");
        auto changed = audit;
        changed["scope_enforced_by_invoking_npm"] = false;
        write(audit_path, changed);
        rejects([&] { fixture.evaluate(); });
        for (const auto& path : {audit_path, fixture.hardening / fixture_image / "tsan-provenance.json",
                                 fixture.hardening / fixture_image / "beta09-fuzz-envelope.json"}) {
            const auto original = path == audit_path ? audit : read_beta09_report(path);
            fs::remove(path);
            rejects([&] { fixture.evaluate(); }, "Missing");
            write(path, original);
        }
        const auto envelope_path = ubuntu / "beta09-security-envelope.json";
        const auto transport_path = ubuntu / "beta08-transport-evidence.json";
        const auto envelope = read_beta09_report(envelope_path);
        const auto transport = read_beta09_report(transport_path);
        changed = envelope;
        changed["compiler_version"] = "14.1.0";
        write(envelope_path, changed);
        rejects([&] { fixture.evaluate(); }, "Unpinned or fabricated");
        for (const auto& [key, bad] : {std::pair{"min_success_rps", 0.0}, std::pair{"max_cpu_percent_one_core", 500.0},
                 std::pair{"rss_growth_kib", 9999999.0}, std::pair{"max_observed_p99_ms", std::numeric_limits<double>::quiet_NaN()}}) {
            auto bad_envelope = envelope;
            auto bad_transport = transport;
            bad_envelope["profiles"]["adc"][key] = bad;
            bad_transport["profiles"]["adc"][key] = bad;
            write(envelope_path, bad_envelope);
            write(transport_path, bad_transport);
            rejects([&] { fixture.evaluate(); }, "performance/resource");
        }
        write(envelope_path, envelope);
        write(transport_path, transport);
        const auto package = fixture.source / "webadmin/package.json";
        changed = Json::parse(read_file(package));
        changed["dependencies"]["runtime"] = "^1.0.0";
        write(package, changed);
        rejects([&] { fixture.evaluate(); });
    });
}
