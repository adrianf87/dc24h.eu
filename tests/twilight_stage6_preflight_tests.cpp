#include "beta_test_support.hpp"
#include "process_test_command.hpp"
#include "../scripts/twilight_evidence.hpp"

namespace {
using namespace beta_test;
using dc24h::twilight::preflight;
const std::string sha(40, 'a');
constexpr auto image = "ubuntu-22.04";

void make_fixture(const fs::path& source, const fs::path& root) {
    for (const auto& file : dc24h::twilight::preflight_files()) {
        const auto target = root / file;
        fs::create_directories(target.parent_path());
        fs::copy_file(source / file, target);
    }
}

void check_report(const Json& report, std::string_view revision) {
    require(report.at("status") == "NO-GO" && report.at("source_sha") == Json(revision) &&
            report.at("active_display_files_checked") == 14 && report.at("github_workflows_checked") == 6,
            "Unexpected static preflight report");
    for (const auto* field : {"complete_final_sha_github_ci_verified", "artifact_zips_independently_hashed",
             "stage_v_documentation_accepted", "owner_release_acceptance_recorded",
             "release_tag_or_production_deployment_authorized"}) {
        require(report.at(field) == false, field);
    }
    const auto serialized = report.dump();
    require(serialized.size() < 4096, "Preflight report should remain bounded");
    excludes(serialized, "password");
}

void check_refusals(const fs::path& source) {
    const std::string zero(40, '0');
    for (const auto& [revision, os] : {std::pair<std::string_view, std::string_view>{"bad", image}, {zero, image},
             {sha, "ubuntu-20.04"}, {sha, "ubuntu-28.04"}, {sha, "debian-13"}}) {
        rejects([&] { preflight(source, revision, os); }, "Exact source");
    }

    struct Change { const char* name; std::string_view marker; std::string_view replacement; };
    for (const Change change : {
        Change{"src/main.cpp", "dc24h.eu", "old-server"},
        {"src/main/hub.cpp", "dc24h.eu", "old-server"},
        {"webadmin/index.html", "dc24h.eu", "old-name"},
        {"webadmin/src/App.tsx", "{PRODUCT_NAME}", "dc24h.eu High Starter"},
        {"include/dc24h/text/public_text.hpp", R"(default_hub_name = "dc24h.eu")", R"(default_hub_name = "dc24h.eu-twilight")"},
        {"include/dc24h/hub/profile.hpp", "Direct Connect hub", "Guest login alpha"},
        {"src/adc/login/welcome.cpp", R"("Software", "dc24h.eu ")", R"("Software", "old-server ")"},
        {"include/dc24h/chat/settings.hpp", "default_welcome_message = dc24h::welcome_message;",
            R"(default_welcome_message = "Welcome to dc24h.eu.";)"},
        {"cmake/version.hpp.in", "Welcome <user-login> to <hub-name>", "Welcome to @DC24H_VERSION@."},
        {"config/dc24h.ini.example", "Welcome <user-login> to <hub-name>", "Welcome to dc24h.eu."},
        {"webadmin/src/languages/pl/common.ts", "Dla ${PRODUCT_NAME}", "Dla starej nazwy"},
        {"webadmin/src/languages/us/common.ts", "Built for ${PRODUCT_NAME}", "Built for the old name"},
        {"src/api/server/status.cpp", "dc24h.eu", "dc24h.eu-twilight"},
        {"webadmin/src/lib/status-contract.ts", "server.product_id === PRODUCT_ID && server.name === PRODUCT_NAME",
            "server.name === PRODUCT_NAME"},
        {"webadmin/server/remote-webauthn.ts", "expectedRPID: rpID", "expectedRPID: 'other'"},
        {"webadmin/server/remote-webauthn.ts", "expectedOrigin: origin", "expectedOrigin: 'https://other.invalid'"},
        {"webadmin/server/remote-gateway.ts", "req.headers.origin !== options.origin", "false"},
        {"config/dc24h.service.example", "Conflicts=dc24h-twilight.service", "# removed"},
        {"config/dc24h.service.example", "AssertPathExists=/etc/dc24h/dc24h-unit-migration-approved", "# removed"},
        {"config/dc24h.sysusers.example", "u dc24h -", "u other -"},
        {"config/apache2-webadmin-https.conf.example", "ServerName dc24h.eu", "ServerName other.invalid"},
        {".github/workflows/build.yml", "github.repository == 'adrianf87/dc24h.eu'", "github.repository == 'other/repo'"},
        {".github/workflows/build.yml", "if: github.repository == 'adrianf87/dc24h.eu'",
            "if: github.repository == 'adrianf87/dc24h.eu' && github.event_name == 'pull_request'"},
        {"README.md", "High Starter v0.9.20-rc.1 pre-release", "is the original project"},
        {"webadmin/package.json", "dc24h-webadmin", "old-package"}}) {
        const TestDirectory directory("dc24h-preflight-refusal");
        make_fixture(source, directory.path);
        const auto target = directory.path / change.name;
        auto text = read_file(target);
        const auto offset = text.find(change.marker);
        require(offset != text.npos, "Unmatched mutation marker: " + std::string(change.name));
        text.replace(offset, change.marker.size(), change.replacement);
        fs::remove(target);
        write_private_file(target, text);
        rejects([&] { preflight(directory.path, sha, image); });
    }
}
} // namespace

int main(int argc, char** argv) {
    return test_main([&] {
        require(argc == 3, "Expected the project source and the Stage VI preflight executable");
        const fs::path source = argv[1];
        for (const auto* os : dc24h::twilight::ubuntu_images) {
            check_report(preflight(source, sha, os), sha);
        }
        check_refusals(source);

        const TestDirectory directory("dc24h-preflight-cli");
        const auto checkout = directory.path / "checkout";
        make_fixture(source, checkout);
        const Arguments git{"/usr/bin/env", "git", "-C", checkout.string()};
        capture(append(git, {"init", "--quiet"})).expect(0);
        capture(append(git, {"-c", "user.name=Test fixture", "-c", "user.email=fixture@example.invalid",
            "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "commit", "--quiet",
            "--allow-empty", "-m", "Stage VI fixture"})).expect(0);
        const auto revision = capture(append(git, {"rev-parse", "HEAD"}));
        revision.expect(0);
        const auto head = revision.out.substr(0, revision.out.find('\n'));
        const auto output = directory.path / "result.json";
        Arguments args{argv[2], "--root", checkout.string(), "--sha", sha, "--os-image", image, "--output", output.string()};
        require(capture(args).status != 0 && !fs::exists(output), "CLI accepted the wrong checkout SHA");
        args[4] = head;
        const auto result = capture(args);
        require(result.status == 0, result.err);
        check_report(Json::parse(read_file(output)), head);
    });
}
