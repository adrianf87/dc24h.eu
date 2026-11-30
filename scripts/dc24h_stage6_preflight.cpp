#include "ci_evidence_policy.hpp"
#include <iostream>

namespace {
using ci_evidence::Json;
namespace fs = ci_tool::fs;
constexpr std::array displays{"src/main.cpp", "src/adc/user_list.cpp",
    "languages/pl/messages.hpp", "languages/us/messages.hpp",
    "include/dc24h/chat/settings.hpp", "config/dc24h.ini.example",
    "webadmin/index.html", "webadmin/remote.html",
    "webadmin/src/lib/branding.ts", "webadmin/public-stage4/index.html"};
const std::map<std::string, int> workflows{
    {"build.yml", 2}, {"beta07-codeql.yml", 1}, {"beta08-hardening.yml", 2},
    {"beta09-stage4-storage.yml", 1}, {"stage4-ubuntu-vm-validation.yml", 1},
    {"stage5-security-e2e.yml", 1}};

std::string read(const fs::path& root, const fs::path& relative) {
    const auto base = fs::canonical(root);
    const auto absolute = fs::canonical(base / relative);
    const auto inside = absolute.lexically_relative(base);
    ci_tool::require(!inside.empty() && !inside.is_absolute() &&
        (*inside.begin() != "..") && fs::is_regular_file(absolute),
        "Missing or external identity source");
    const auto data = ci_evidence::read(absolute, 1024 * 1024);
    ci_tool::require(!data.empty(), "Missing or unbounded identity source");
    return data;
}
void require(const std::string& body, std::initializer_list<std::string_view> phrases,
             std::string_view area) {
    for (const auto phrase : phrases)
        ci_tool::require(body.find(phrase) != std::string::npos,
                         std::string("Product identity or security contract regressed: ") + std::string(area));
}
std::size_t count(const std::string& value, std::string_view needle) {
    std::size_t total = 0, position = 0;
    while ((position = value.find(needle, position)) != std::string::npos) {
        ++total;
        position += needle.size();
    }
    return total;
}
Json evaluate(const fs::path& root, const std::string& sha, const std::string& image) {
    using namespace ci_evidence;
    ci_tool::require(ci_tool::valid_sha(sha, true) && ci_tool::ubuntu_image(image),
                     "Exact source SHA and hosted Ubuntu image required");
    static const std::regex old_brand(
        R"(dc24h\.eu[ -]high[ -]starter|\bhigh starter\b|dc24h\.eu-twilight)",
        std::regex_constants::icase);
    for (const char* filename : displays) {
        const auto body = read(root, filename);
        ci_tool::require(body.find("dc24h.eu") != std::string::npos &&
                         !std::regex_search(body, old_brand),
                         "Unreviewed legacy user-facing branding");
    }
    ci_tool::require(count(read(root, "src/main.cpp"), "dc24h.eu") == 2 &&
        count(read(root, "webadmin/index.html"), "dc24h.eu") == 2,
        "Incomplete operator or WebAdmin rebranding");
    require(read(root, "src/adc/user_list.cpp"), {"\"NIdc24h.eu\"", "\"DEDirect Connect hub\""},
            "ADC wire-visible hub identity");
    for (const char* filename : {"webadmin/src/App.tsx", "webadmin/src/remote/RemoteApp.tsx"}) {
        const auto body = read(root, filename);
        require(body, {"{PRODUCT_NAME}"}, "WebAdmin brand");
        ci_tool::require(!std::regex_search(body, old_brand), "Unreviewed legacy WebAdmin brand");
    }
    require(read(root, "webadmin/src/languages/pl/index.ts"),
            {"footer: `Dla ${PRODUCT_NAME}`"}, "PL footer");
    require(read(root, "webadmin/src/languages/us/index.ts"),
            {"footer: `Built for ${PRODUCT_NAME}`"}, "EN footer");
    require(read(root, "src/api/server.cpp"),
            {R"(\"product_id\":\"dc24h\")", R"(\"name\":\"dc24h.eu\")"}, "C++ API identity");
    const auto status = read(root, "webadmin/src/lib/status.ts");
    require(status, {"const PRODUCT_ID = \"dc24h\";",
        "const STATUS_API_VERSION = \"v1\";", "root.api_version === STATUS_API_VERSION",
        "server.product_id === PRODUCT_ID && server.name === PRODUCT_NAME"},
        "WebAdmin status identity");
    ci_tool::require(count(status, "!hasStatusIdentity(root, server)") == 2,
                     "Both WebAdmin status adapters must validate identity");
    const auto webauthn = read(root, "webadmin/server/remote-webauthn.ts");
    require(webauthn, {"rpName: PRODUCT_NAME, rpID", "parsed.hostname !== rpID",
        "expectedOrigin: origin", "expectedRPID: rpID"}, "Passkey RP and Origin");
    ci_tool::require(count(webauthn, "expectedOrigin: origin") == 2 &&
        count(webauthn, "expectedRPID: rpID") == 2 &&
        count(read(root, "webadmin/server/remote-gateway.ts"),
              "req.headers.origin !== options.origin") == 2,
        "An enrollment/login or remote gateway Origin/RP guard was removed");
    require(read(root, "config/dc24h.service.example"),
        {"Conflicts=dc24h-twilight.service",
         "AssertPathExists=/etc/dc24h/dc24h-unit-migration-approved",
         "User=dc24h", "Group=dc24h", "WorkingDirectory=/var/lib/dc24h",
         "ExecStart=/usr/local/bin/dc24h "}, "Guarded systemd migration example");
    ci_tool::require(count(read(root, "config/apache2-webadmin-https.conf.example"),
                           "ServerName dc24h.eu") == 2,
        "Preserved infrastructure hostname changed");
    require(read(root, "config/dc24h.sysusers.example"), {"u dc24h -"}, "system user");
    const auto package = Json::parse(read(root, "webadmin/package.json"));
    const auto lock = Json::parse(read(root, "webadmin/package-lock.json"));
    ci_tool::require(get(package, "name") == "dc24h-webadmin" &&
        get(lock, "name") == get(package, "name") &&
        get(get(get(lock, "packages"), ""), "name") == get(package, "name"),
        "WebAdmin npm manifest and lock name diverged");
    static const std::regex repo_guard("github\\.repository == '([^']+)'");
    for (const auto& [workflow, count_expected] : workflows) {
        const auto text = read(root, fs::path(".github/workflows") / workflow);
        std::vector<std::string> guards;
        for (auto it = std::sregex_iterator(text.begin(), text.end(), repo_guard);
             it != std::sregex_iterator(); ++it) guards.push_back((*it)[1]);
        ci_tool::require(guards.size() == static_cast<std::size_t>(count_expected) &&
            std::all_of(guards.begin(), guards.end(), [](const auto& name) {
                return name == "adrianf87/dc24h.eu";
            }), "Hosted CI no longer selects the canonical repository");
    }
    require(read(root, "README.md"), {"# dc24h.eu", "High Starter v0.9.20-rc.1 pre-release",
        "<summary>Beta</summary>", "<summary>Alpha</summary>",
        "github.com/adrianf87/dc24h.eu-high-starter"}, "brand and historical provenance");
    return {{"schema", 1}, {"source_sha", sha}, {"os_image", image},
        {"stage", "dc24h-rebrand-static-preflight"},
        {"active_display_files_checked", displays.size()},
        {"github_workflows_checked", workflows.size()},
        {"active_branding_and_api_name_strict", true},
        {"passkey_origin_rpid_guards_present", true},
        {"legacy_systemd_conflict_and_marker_present", true},
        {"stable_dns_service_user_and_data_paths_preserved", true},
        {"npm_and_repository_identity_checked", true},
        {"historical_high_starter_provenance_retained", true},
        {"complete_final_sha_github_ci_verified", false},
        {"artifact_zips_independently_hashed", false},
        {"stage_v_documentation_accepted", false},
        {"owner_release_acceptance_recorded", false},
        {"release_tag_or_production_deployment_authorized", false}, {"status", "NO-GO"}};
}
} // namespace

int main(int argc, char** argv) {
    try {
        const auto args = ci_tool::arguments(argc, argv,
            {"--root", "--sha", "--os-image", "--output"});
        ci_tool::require(ci_evidence::git_head(args.at("--root")) == args.at("--sha"),
                         "Source tree does not match exact checkout head");
        ci_tool::write_exclusive(args.at("--output"),
            evaluate(args.at("--root"), args.at("--sha"), args.at("--os-image")));
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Stage VI static source identity refused: " << error.what() << '\n';
        return 1;
    }
}
