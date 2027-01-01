#include "beta_source_checks.hpp"

#include <regex>

namespace {
using namespace beta_test;

std::size_t count_matches(std::string_view text, std::string_view phrase) {
    std::size_t count = 0;
    for (auto offset = text.find(phrase); offset != text.npos; offset = text.find(phrase, offset + phrase.size())) {
        ++count;
    }
    return count;
}

void check_runner_policy(SourceChecks& sources) {
    for (const auto retired : {"self-hosted-runner-debian13", ".github/workflows/debian13-supplemental.yml",
                              ".github/workflows/debian13-stage2-sudo.yml",
                              ".github/workflows/debian13-stage3-adcs-preflight.yml",
                              ".github/workflows/debian13-stage3-adcs-activation.yml",
                              "scripts/public_stage3_adcs_preflight.py", "scripts/public_stage3_adcs_activate.py",
                              "scripts/public_stage3_qualification_host.py", "scripts/stage3_premerge_evidence.py"}) {
        sources.expect(!fs::exists(sources.root() / retired), "Retired runner code still exists: " + std::string(retired));
    }

    const auto workflow_dir = sources.root() / ".github/workflows";
    const std::regex self_hosted(R"(runs-on:\s*\[?self-hosted)");
    for (const auto& entry : fs::directory_iterator(workflow_dir)) {
        if (entry.path().extension() == ".yml") {
            const auto path = entry.path().lexically_relative(sources.root());
            const auto yaml = sources.check(path, {}, {"twilight-debian13-stage2", "github-runner", "self-hosted-runner-debian13"});
            sources.expect(!std::regex_search(yaml, self_hosted), path.string() + " selects a self-hosted runner");
        }
    }

    sources.check("README.md", {}, {"self-hosted-runner-debian13", "github-runner"});
    for (const auto& entry : fs::recursive_directory_iterator(sources.root() / "doc")) {
        if (entry.path().extension() == ".md") {
            sources.check(entry.path().lexically_relative(sources.root()), {},
                          {"self-hosted-runner-debian13", "github-runner"});
        }
    }

    sources.check(".github/workflows/public-stage3-qualification.yml",
        {"  pull_request:", "  push:", "os: [ubuntu-22.04, ubuntu-24.04, ubuntu-26.04]",
         "runs-on: ${{ matrix.os }}", "sudo -n id -u", "group: [two-client, tls-fixtures, stability]",
         "needs: [offline, sandbox, loopback]", "contents: read", "stage3_qualification\" run offline",
         "stage3_qualification\" report", R"(test "$RUNNER_ENVIRONMENT" = github-hosted)"},
        {"systemctl restart", "sudo -n python3", "premerge-host:", "RUN_STAGE3_PUBLIC_QUALIFICATION",
         "self-hosted", "ssh ", "tls-public", "exposure", "two-client-public", "stage3_qualification\" run ncdc",
         "python3 -m stage3"});
    sources.check(".github/workflows/debian13-stage3-full-qualification.yml",
        {"  workflow_dispatch:", "RUN_STAGE3_PUBLIC_EXTENDED_STABILITY", "stage3_qualification\" run extended",
         "inputs.production_restarts_ack == false", "bash .github/scripts/install-ci-deps.sh ncdc",
         "contents: read", R"(test "$RUNNER_ENVIRONMENT" = github-hosted)"},
        {"systemctl restart", "sudo -n python3", "premerge-host:", "RUN_STAGE3_PUBLIC_QUALIFICATION",
         "self-hosted", "ssh ", "python3 -m stage3"});
    sources.expect(!fs::exists(sources.root() / ".github/actionlint.yaml"), "Retired custom-runner actionlint shim remains");
}

void check_repository_guards(SourceChecks& sources) {
    constexpr std::array workflows{
        std::pair{"build.yml", 3u}, std::pair{"beta07-codeql.yml", 1u}, std::pair{"beta08-hardening.yml", 2u},
        std::pair{"beta09-stage4-storage.yml", 1u}, std::pair{"stage4-ubuntu-vm-validation.yml", 1u},
        std::pair{"stage5-security-e2e.yml", 1u}
    };
    const std::regex guarded_job(R"(^    if: (.*github\.repository.*)$)", std::regex_constants::multiline);
    for (const auto& [workflow, expected] : workflows) {
        const auto yaml = sources.check(fs::path(".github/workflows") / workflow);
        unsigned count = 0;
        for (auto it = std::sregex_iterator(yaml.begin(), yaml.end(), guarded_job); it != std::sregex_iterator{}; ++it) {
            sources.expect((*it)[1] == "github.repository == 'adrianf87/dc24h.eu'",
                           std::string(workflow) + " has an unexpected hosted CI repository or event guard");
            ++count;
        }
        sources.expect(count == expected, std::string(workflow) + " has an unexpected number of hosted CI repository guards");
    }
}

void check_build(SourceChecks& sources) {
    sources.check("CMakeLists.txt",
        {"project(dc24h VERSION 0.9.20 LANGUAGES CXX)", R"(set(DC24H_VERSION "0.9.20-rc.2+build.96"))",
         "include(cmake/LinuxTargets.cmake)", "include(cmake/TestSupport.cmake)", "include(cmake/ReleaseTests.cmake)"},
        {R"(set(DC24H_VERSION "alpha-)"});
    sources.check("cmake/LinuxTargets.cmake", {"add_executable(dc24h-service-controller"});
    sources.check("cmake/TestSupport.cmake", {"service.controller.process"});
    sources.check("cmake/ReleaseTests.cmake", {"add_beta_fixture_test(beta.baseline "});
    sources.check("cmake/version.hpp.in", {R"(inline constexpr std::string_view version = "@DC24H_VERSION@";)"});
    const auto workflow = sources.check(".github/workflows/build.yml",
        {"os: [ubuntu-22.04, ubuntu-24.04, ubuntu-26.04]", "sanitizer: [address, undefined]",
         "npm audit --omit=dev --audit-level=high", "feature/stage4-webadmin-dedicated-service", "pull_request:",
         "name: CI (C++ and WebAdmin)", "needs: [application, sanitizers, webadmin-static-preview]",
         "DC24H_REQUIRE_SYSTEMD_HOST: '1'"},
        {R"sh(test "$(nproc)" -eq 4)sh", "debian_compat:", "container:", "server-747585786", "self-hosted", "ubuntu-latest"});
    sources.expect(count_matches(workflow, "runs-on: ${{ matrix.os }}") == 2 &&
                   count_matches(workflow, "runs-on: ubuntu-22.04") == 1,
                   "Application and sanitizers must test all three Ubuntu versions");
    sources.check("tests/systemd_sandbox_tests.cpp",
        {R"(env_is("DC24H_REQUIRE_SYSTEMD_HOST", "1"))", R"("--require-systemd-host")", "if (must_run)"});
    sources.check(".github/scripts/install-ci-deps.sh",
        {"GITHUB_ACTIONS:-", "RUNNER_ENVIRONMENT:-", "/etc/apt/sources.list.d/ubuntu.sources", "/etc/apt/sources.list",
         "Dir::Etc::sourcelist=", "Dir::Etc::sourceparts=-",
         R"(apt-get "${apt_network_options[@]}" -o APT::Update::Error-Mode=any update)", "for attempt in 1 2; do",
         R"(exit "$update_status")", "for attempt in 1 2 3; do", R"(exit "$download_status")",
         "--download-only", "--no-download", "--no-install-recommends"},
        {"--allow-unauthenticated", "Acquire::AllowInsecureRepositories", "APT::Get::AllowUnauthenticated", "|| true"});
    check_repository_guards(sources);
    check_runner_policy(sources);
}

void check_release_history(SourceChecks& sources) {
    sources.check("README.md",
        {"# dc24h.eu", "Current code version: 0.9.20-rc.2+build.96", "High Starter v0.9.20-rc.1 pre-release",
         "Release and production activation require Owner approval", "beta-0.3.11–beta-0.3.12 Stage IV",
         "beta-0.3.8–beta-0.3.10 Stage III", "beta-0.3.4–beta-0.3.7 Stage II",
         "beta-0.2.7–beta-0.2.12 Consolidated hardening", "beta-0.2.6 Status projection privacy",
         "beta-0.2.5 Apache2/HTTPS/loopback boundary", "beta-0.2.4 Sessions and CSRF",
         "beta-0.2.3 Authentication and revalidation", "beta-0.2.2 HTTP request hardening",
         "beta-0.2.1 Maintenance baseline", "beta-0.2 Remote WebAdmin", "beta-0.1.8 Development baseline",
         "<summary>Alpha 0.9.x (17 releases)</summary>"});
    sources.check("doc/README.md",
        {"Current dc24h.eu code:", "0.9.20-rc.2+build.96",
         "Release and production activation require Owner approval"});
    sources.check("doc/us/BETA.md",
        {"# Combined hardening release — beta-0.2.7 to beta-0.2.12",
         "## beta-0.2.9 — private API response hardening", "## beta-0.2.12 — final verification boundary",
         "# Minimal status projection and API failures — beta-0.2.6",
         "# Apache2, HTTPS and loopback boundary — beta-0.2.5",
         "# Session lifetime, rotation and CSRF — beta-0.2.4",
         "# Authentication and live authorization — beta-0.2.3",
         "# HTTP request allowlist hardening — beta-0.2.2", "`beta-0.2-code`",
         "# Maintenance baseline — beta-0.2.1", "Branch `beta-0.2.1` starts from protected `main`",
         "# Remote WebAdmin read-only gateway — beta-0.2", "# Development baseline — beta-0.1.8",
         "Branch `beta-0.1.8` starts from protected main `cebcd12`.",
         "# Hub service controls in WebAdmin — beta-0.1.7", "# Read-only service controller — beta-0.1.5",
         "Branch `beta-0.1.5` starts from main `e8d00ae`.", "# WebAdmin configuration editor — beta-0.1.4",
         "Branch `beta-0.1.4` starts from main `3f7f03d`.", "# Atomic configuration write — beta-0.1.3",
         "Branch `beta-0.1.3` starts from main `83b224c`.", "# Configuration review — beta-0.1.2",
         "The branch name is `beta-0.1.2`.", "# Management foundation — beta-0.1.1",
         "The branch name is `beta-0.1.1`.", "The hub, the API and WebAdmin report `beta-0.1.1`.",
         "main `075081f`", "The branch starts from main `423a958`.", "The branch name is `beta-0.1`.",
         "Schema v9 is unchanged.", "`configuration.manage` and `hub.manage` stay unimplemented",
         "This is not a production release.", "No residual threat is closed.",
         "public GitHub-hosted runners `ubuntu-22.04`, `ubuntu-24.04` and `ubuntu-26.04`",
         "four logical CPUs and 16 GB"});
    sources.check("doc/pl/BETA.md",
        {"# Zbiorcze wydanie poprawek — beta-0.2.7 do beta-0.2.12",
         "## beta-0.2.9 — odpowiedzi prywatnego API", "## beta-0.2.12 — końcowa granica weryfikacji",
         "# Minimalizacja statusu i błędy API — beta-0.2.6",
         "# Apache2, HTTPS i granica loopback — beta-0.2.5",
         "# Czas życia sesji, rotacja i CSRF — beta-0.2.4",
         "# Uwierzytelnianie i bieżąca autoryzacja — beta-0.2.3",
         "# Uszczelnienie walidacji HTTP — beta-0.2.2", "`beta-0.2-code`",
         "# Wersja bazowa utrzymania — beta-0.2.1", "Gałąź `beta-0.2.1` powstaje z chronionego `main`",
         "# Lokalna brama WebAdmin tylko do odczytu — beta-0.2", "# Wersja bazowa rozwoju — beta-0.1.8",
         "Gałąź `beta-0.1.8` powstaje z chronionego main `cebcd12`.",
         "# Sterowanie usługą huba w WebAdmin — beta-0.1.7",
         "# Kontroler usługi tylko do odczytu — beta-0.1.5", "Gałąź `beta-0.1.5` powstaje z main `e8d00ae`.",
         "# Edytor konfiguracji WebAdmin — beta-0.1.4", "Gałąź `beta-0.1.4` powstaje z main `3f7f03d`.",
         "# Atomowy zapis konfiguracji — beta-0.1.3", "Gałąź `beta-0.1.3` powstaje z main `83b224c`.",
         "# Przegląd konfiguracji — beta-0.1.2", "Nazwa gałęzi to `beta-0.1.2`.",
         "# Fundament zarządzania — beta-0.1.1", "Nazwa gałęzi to `beta-0.1.1`.",
         "Hub, API i WebAdmin zgłaszają `beta-0.1.1`.", "main `075081f`", "Gałąź powstaje z main `423a958`.",
         "Nazwa gałęzi to `beta-0.1`.", "Schemat v9 pozostaje bez zmian.",
         "`configuration.manage` i `hub.manage` pozostają niezaimplementowane",
         "To nie jest wydanie produkcyjne.", "Żadne zagrożenie szczątkowe nie jest zamknięte.",
         "publicznych runnerach GitHub-hosted `ubuntu-22.04`, `ubuntu-24.04` i `ubuntu-26.04`",
         "cztery logiczne CPU i 16 GB"});
}

void check_management(SourceChecks& sources) {
    sources.check("src/api/accounts/management.cpp",
        {R"(schema\":2)", "configuration.read", "configuration.validate", "configuration.write",
         "configuration.restore", "hub.status", "hub.start", "hub.stop", "hub.restart", "not_implemented"});
    sources.check("src/api/accounts.cpp",
        {R"("/api/v1/management/configuration")", "configuration_review_request"});
    sources.check("src/configuration/review.cpp",
        {"Review::read() const", "Review::validate_candidate", "HMAC(EVP_sha256()", "StaleReview()"});
    sources.check("doc/us/CONFIGURATION_REVIEW.md",
        {"beta-0.1.2", "hub_active_available", "written"});
    sources.check("doc/pl/CONFIGURATION_REVIEW.md",
        {"beta-0.1.2", "hub_active_available", "written"});
    sources.check("doc/us/CONFIGURATION_WRITE.md",
        {"beta-0.1.3", "configuration.write", "outcome_unknown", ".dc24h.bak"});
    sources.check("doc/pl/CONFIGURATION_WRITE.md",
        {"beta-0.1.3", "configuration.write", "outcome_unknown", ".dc24h.bak"});
    sources.check("doc/us/CONFIGURATION_EDITOR.md",
        {"beta-0.1.4", "configuration.manage", "409 stale", "503 outcome_unknown", "Require local"});
    sources.check("doc/pl/CONFIGURATION_EDITOR.md",
        {"beta-0.1.4", "configuration.manage", "409 stale", "503 outcome_unknown", "Require local"});
    sources.check("src/service_control/controller.cpp",
        {"SO_PEERCRED", R"(STATUS\n)", "systemctl", "dc24h.service", "execve", "O_NOFOLLOW",
         R"("START dc24h.service\n")", R"("STOP dc24h.service\n")", R"("RESTART dc24h.service\n")",
         "dc24h-maintenance"});
    sources.check("src/api/accounts.cpp",
        {R"("/api/v1/management/hub/start")", R"("/api/v1/management/hub/stop")",
         R"("/api/v1/management/hub/restart")", R"("/api/v1/management/hub/status")"});
    sources.check("src/api/accounts/service.cpp",
        {"confirm", "begin_service", "finish_service", "SO_PEERCRED", "dc24h-maintenance"});
    sources.check("doc/us/SERVICE_OPERATIONS.md",
        {"beta-0.1.6", "Owner", "started", "outcome_unknown", "Polkit"});
    sources.check("doc/pl/SERVICE_OPERATIONS.md",
        {"beta-0.1.6", "Owner", "started", "outcome_unknown", "Polkit"});
    sources.check("doc/us/SERVICE_CONTROLLER.md",
        {"beta-0.1.5", "SO_PEERCRED", "systemd_unavailable", "beta-0.1.6"});
    sources.check("doc/pl/SERVICE_CONTROLLER.md",
        {"beta-0.1.5", "SO_PEERCRED", "systemd_unavailable", "beta-0.1.6"});
    sources.check("config/apache2-webadmin-https-proxy.conf.example",
        {"management(?:/authorize|/configuration", "management/(?:authorize|configuration"});
    sources.check("webadmin/server/account-api.ts",
        {"/admin-api/v1/management/authorize", "not_implemented", "parseConfigurationReview",
         "parseConfigurationValidation", "parseConfigurationWrite", "parseHubServiceStatus",
         "parseHubServiceResult"});
    sources.check("webadmin/src/components/ConfigurationEditor.tsx",
        {"configurationChanges", "configEditConfirm", "configEditRestoreConfirm", "adminHeaders()"});
    sources.check("include/dc24h/admin/access.hpp",
        {"inline constexpr std::array<RouteTemplate, 12> access_routes{{",
         "Owner-only fixed hub status/action"});
    sources.check_group({"webadmin/src/lib/status.ts", "webadmin/src/lib/status-contract.ts",
        "webadmin/src/lib/status-snapshot.ts"},
        {R"(export const WEBADMIN_VERSION = "0.9.20-rc.2+build.96";)", "function validProductVersion",
         "!validProductVersion(server.version)", "UnsupportedStatusContract"});
    sources.check("src/security/roles.cpp", {"return !permission_key(p).empty();"});
    sources.check("webadmin/src/components/HubService.tsx",
        {"hubServiceConfirm", "hubServiceUnknown", "hubServiceVerifying", "serviceConfirmation",
         "adminHeaders()"});
    sources.check("webadmin/src/lib/hub-service.ts",
        {"parseHubServiceStatus", "parseHubServiceResult", R"("dc24h.service")"});
    sources.check("webadmin/src/lib/json-content-type.ts",
        {"isJsonContentType", R"(application\/json)", "charset", "utf-8"});
    for (const auto adapter : {"local-api.ts", "account-api.ts", "public-backend.ts", "remote-gateway-http.ts"}) {
        sources.check(fs::path("webadmin/server") / adapter, {"readPrivateApiJson("});
    }
    sources.check("webadmin/server/private-api-json.ts",
        {R"(response.headersDistinct["content-type"])", "isJsonContentType(mediaTypes[0])", "assembled?.fill(0)",
         "part.fill(0)", "fatal: true", R"(response.once("close",)"});
    sources.check("doc/us/HUB_WEBADMIN.md", {"beta-0.1.7", "Owner", "outcome_unknown", "Apache"});
    sources.check("doc/pl/HUB_WEBADMIN.md", {"beta-0.1.7", "Owner", "outcome_unknown", "Apache"});
}

void check_remote_access(SourceChecks& sources) {
    sources.check("doc/us/REMOTE_GATEWAY.md",
        {"beta-0.2", "local-only", "MFA", "CSRF", "administrator"});
    sources.check("doc/pl/REMOTE_GATEWAY.md",
        {"beta-0.2", "lokalny", "MFA", "CSRF", "administrator"});
    sources.check("doc/us/REMOTE_PILOT.md",
        {"beta-0.3.10", "127.0.0.1:8443", "ssh -N -T", "--ca-file"});
    sources.check("doc/pl/REMOTE_PILOT.md",
        {"beta-0.3.10", "127.0.0.1:8443", "ssh -N -T", "--ca-file"});
    sources.check("doc/us/RELEASE_BETA_0.3.md", {"beta-0.3.12", "CI", "MFA", "rollback"});
    sources.check("doc/pl/RELEASE_BETA_0.3.md", {"beta-0.3.12", "CI", "MFA", "wycofanie"});
    sources.check("src/operations/remote_pilot_check.cpp",
        {"CURLOPT_CAINFO", R"("localhost", 8443)", "CURLOPT_SSL_VERIFYPEER, 1L", "CURLOPT_SSL_VERIFYHOST, 2L"});
    sources.check("config/apache2-webadmin-remote.conf.example",
        {"SSLHonorCipherOrder On", "SSLCipherSuite", "Listen 127.0.0.1:8443"});
    sources.check("cmake/TestSupport.cmake", {"remote.pilot.preflight"});
    sources.check("webadmin/server/remote-main.ts",
        {"loadTotpVerifier", "mfaVerify: mfa.verify", "127.0.0.1"});
    sources.check_group({"webadmin/server/remote-mfa.ts", "webadmin/server/remote-mfa-replay.ts"},
        {"timingSafeEqual", "fsyncSync", "openPrivateLeaf", "lastUsed"});
    sources.check("webadmin/server/remote-private-path.ts", {"O_NOFOLLOW", "openPrivateLeaf"});
    sources.check("webadmin/src/remote/remote-client.ts", {"s.mfa === true"});
    sources.check("webadmin/src/remote/RemoteSignIn.tsx", {R"(name="otp")"});
    sources.check_group({"tests/database_migrations_tests.cpp", "tests/database_migrations_tests_migration_locking.inc"},
        {"require(migration_catalog().size() == 15 && entries[0].info.version == 1 && entries[1].info.version == 2);",
         R"(require(entries[8].info.version == 9 && entries[8].info.name == "audit_events");)",
         R"(require(entries[9].info.version == 10 && entries[9].info.name == "configuration_audit");)",
         R"(require(entries[10].info.version == 11 && entries[10].info.name == "hub_service_audit");)"});
}

} // namespace

int main(int argc, char** argv) {
    return beta_test::test_main([&] {
        beta_test::require(argc == 2, "Expected the project source directory");
        beta_test::SourceChecks sources(argv[1]);
        check_build(sources);
        check_release_history(sources);
        check_management(sources);
        check_remote_access(sources);
        sources.finish();
        std::cout << "Beta 0.3 safety baseline and RC.2 Build 96 candidate metadata verified\n";
    });
}
