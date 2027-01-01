#include "twilight_evidence.hpp"

#include <algorithm>
#include <fstream>
#include <functional>
#include <regex>
#include <sstream>
#include <stdexcept>

namespace dc24h::twilight {
namespace {

constexpr auto brand = "dc24h.eu";
struct SourceRule {
    const char* path;
    std::vector<std::string_view> required;
};
const std::vector<SourceRule> display = {
    {"src/main.cpp", {brand}},
    {"src/main/hub.cpp", {brand}},
    {"src/adc/login/welcome.cpp", {R"(message_field(profile, "Software", "dc24h.eu " + std::string(dc24h::version)))"}},
    {"src/adc/user_list.cpp", {R"(emplace_back("NI").append(profile.name))", R"(emplace_back("DE").append(profile.description))"}},
    {"include/dc24h/hub/profile.hpp", {R"(default_description = "Direct Connect hub")"}},
    {"include/dc24h/text/public_text.hpp", {R"(default_hub_name = "dc24h.eu")"}},
    {"languages/pl/messages.hpp", {brand}},
    {"languages/us/messages.hpp", {brand}},
    {"include/dc24h/chat/settings.hpp", {R"(#include "dc24h/version.hpp")", "default_welcome_message = dc24h::welcome_message;"}},
    {"config/dc24h.ini.example", {brand, "welcome_message = Welcome <user-login> to <hub-name>"}},
    {"webadmin/index.html", {brand}},
    {"webadmin/remote.html", {brand}},
    {"webadmin/src/lib/branding.ts", {brand}},
    {"webadmin/public-stage4/index.html", {brand}}
};

constexpr auto applications = {"webadmin/src/App.tsx", "webadmin/src/remote/RemoteApp.tsx"};
const std::vector<SourceRule> contracts = {
    {"cmake/version.hpp.in", {R"(std::string_view welcome_message = "Welcome <user-login> to <hub-name>";)"}},
    {"webadmin/src/languages/pl/common.ts", {"footer: `Dla ${PRODUCT_NAME}`"}},
    {"webadmin/src/languages/us/common.ts", {"footer: `Built for ${PRODUCT_NAME}`"}},
    {"src/api/server/status.cpp", {R"(\"product_id\":\"dc24h\")", R"(\"name\":\"dc24h.eu\")"}},
    {"webadmin/src/lib/status-contract.ts", {R"(const PRODUCT_ID = "dc24h";)", R"(const STATUS_API_VERSION = "v1";)",
        "return root.api_version === STATUS_API_VERSION && hasProductIdentity(server);",
        "return server.product_id === PRODUCT_ID && server.name === PRODUCT_NAME;"}},
    {"webadmin/server/remote-webauthn.ts", {"rpName: PRODUCT_NAME, rpID", "parsed.hostname !== rpID",
        "expectedOrigin: origin", "expectedRPID: rpID"}},
    {"config/dc24h.service.example", {"Conflicts=dc24h-twilight.service",
        "AssertPathExists=/etc/dc24h/dc24h-unit-migration-approved", "User=dc24h", "Group=dc24h",
        "WorkingDirectory=/var/lib/dc24h", "ExecStart=/usr/local/bin/dc24h "}},
    {"config/dc24h.sysusers.example", {"u dc24h -"}},
    {"README.md", {"# dc24h.eu", "High Starter v0.9.20-rc.1 pre-release", "<summary>Beta</summary>",
        "<summary>Alpha</summary>", "github.com/adrianf87/dc24h.eu-high-starter"}}
};

struct CountRule { const char* path; std::string_view text; unsigned count; };
constexpr CountRule counts[] = {
    {"src/main.cpp", brand, 1},
    {"src/main/hub.cpp", brand, 1},
    {"webadmin/index.html", brand, 2},
    {"webadmin/src/lib/status.ts", "!hasStatusIdentity(root, server)", 1},
    {"webadmin/src/lib/status-snapshot.ts", "!hasStatusIdentity(root, server)", 1},
    {"webadmin/server/remote-webauthn.ts", "expectedOrigin: origin", 2},
    {"webadmin/server/remote-webauthn.ts", "expectedRPID: rpID", 2},
    {"webadmin/server/remote-gateway.ts", "req.headers.origin !== options.origin", 2},
    {"config/apache2-webadmin-https.conf.example", "ServerName dc24h.eu", 2}
};

constexpr std::pair<const char*, unsigned> workflows[] = {
    {"build.yml", 3}, {"beta07-codeql.yml", 1}, {"beta08-hardening.yml", 2},
    {"beta09-stage4-storage.yml", 1}, {"stage4-ubuntu-vm-validation.yml", 1}, {"stage5-security-e2e.yml", 1}
};
constexpr auto npm_files = {"webadmin/package.json", "webadmin/package-lock.json"};

std::string read(const fs::path& root, const fs::path& relative) {
    std::error_code error;
    const auto target = fs::canonical(root / relative, error);
    const auto relation = target.lexically_relative(root);
    if (error || relation.empty() || *relation.begin() == ".." || !fs::is_regular_file(target)) {
        throw std::invalid_argument("Missing, unbounded or external identity source: " + relative.string());
    }
    const auto size = fs::file_size(target);
    if (size == 0 || size > 1024 * 1024) {
        throw std::invalid_argument("Missing, unbounded or external identity source: " + relative.string());
    }
    std::ifstream input(target, std::ios::binary);
    std::string text(static_cast<std::size_t>(size), '\0');
    if (!input.read(text.data(), static_cast<std::streamsize>(size)) || input.peek() != std::char_traits<char>::eof()) {
        throw std::invalid_argument("Cannot read bounded identity source: " + relative.string());
    }
    // Validate UTF-8 and normalize line endings before matching source text.
    static_cast<void>(Json(text).dump());
    std::size_t written = 0;
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (text[i] != '\r') {
            text[written++] = text[i];
        } else if (i + 1 == text.size() || text[i + 1] != '\n') {
            text[written++] = '\n';
        }
    }
    text.resize(written);
    return text;
}

void require_text(std::string_view text, const std::vector<std::string_view>& phrases, const char* path) {
    for (const auto phrase : phrases) {
        if (text.find(phrase) == text.npos) {
            throw std::invalid_argument("Product identity or security contract regressed: " + std::string(path));
        }
    }
}

void reject_legacy(const std::string& text, const char* path) {
    static const std::regex legacy(R"(dc24h\.eu[ -]high[ -]starter|\bhigh starter\b|dc24h\.eu-twilight)", std::regex::icase);
    if (std::regex_search(text, legacy)) {
        throw std::invalid_argument("Unreviewed legacy user-facing branding: " + std::string(path));
    }
}

unsigned count_text(std::string_view text, std::string_view phrase) {
    unsigned count = 0;
    for (auto off = text.find(phrase); off != text.npos; off = text.find(phrase, off + phrase.size())) {
        ++count;
    }
    return count;
}

void check_workflows(const fs::path& root) {
    constexpr std::string_view guard = "    if: github.repository == 'adrianf87/dc24h.eu'";
    for (const auto& [workflow, expected] : workflows) {
        std::istringstream input(read(root, fs::path(".github/workflows") / workflow));
        unsigned actual = 0;
        for (std::string line; std::getline(input, line);) {
            if (line.starts_with("    if: ") && line.find("github.repository") != line.npos) {
                actual += 1;
                if (line != guard) {
                    throw std::invalid_argument(std::string(workflow) + ": unexpected hosted CI repository or event guard");
                }
            }
        }
        if (actual != expected) {
            throw std::invalid_argument(std::string(workflow) + ": unexpected hosted CI repository guard count");
        }
    }
}
} // namespace

std::vector<std::string> preflight_files() {
    std::vector<std::string> paths;
    for (const auto& group : {std::cref(display), std::cref(contracts)}) {
        for (const auto& rule : group.get()) {
            paths.emplace_back(rule.path);
        }
    }
    for (const auto& rule : counts) {
        paths.emplace_back(rule.path);
    }
    paths.insert(paths.end(), applications.begin(), applications.end());
    paths.insert(paths.end(), npm_files.begin(), npm_files.end());
    for (const auto& [workflow, expected] : workflows) {
        paths.push_back(".github/workflows/" + std::string(workflow));
    }
    std::ranges::sort(paths);
    paths.erase(std::unique(paths.begin(), paths.end()), paths.end());
    return paths;
}

Json preflight(const fs::path& source, std::string_view sha, std::string_view image) {
    if (!lower_hex(sha, 40) || sha == std::string(40, '0') ||
        std::ranges::find(ubuntu_images, image) == ubuntu_images.end()) {
        throw std::invalid_argument("Exact source SHA and GitHub-hosted Ubuntu image required");
    }
    const auto root = fs::canonical(source);
    for (const auto& [path, phrases] : display) {
        const auto text = read(root, path);
        reject_legacy(text, path);
        require_text(text, phrases, path);
    }
    for (const auto& [path, phrases] : contracts) {
        require_text(read(root, path), phrases, path);
    }
    for (const auto* path : applications) {
        const auto text = read(root, path);
        require_text(text, {"{PRODUCT_NAME}"}, path);
        reject_legacy(text, path);
    }
    for (const auto& rule : counts) {
        if (count_text(read(root, rule.path), rule.text) != rule.count) {
            throw std::invalid_argument("Identity or guard count changed: " + std::string(rule.path));
        }
    }
    const auto package = Json::parse(read(root, "webadmin/package.json"));
    const auto lock = Json::parse(read(root, "webadmin/package-lock.json"));
    if (package.at("name") != "dc24h-webadmin" || lock.at("name") != package.at("name") ||
        lock.at("packages").at("").at("name") != package.at("name")) {
        throw std::invalid_argument("WebAdmin npm manifest and lock name diverged");
    }
    check_workflows(root);
    return {
        {"schema", 1}, {"source_sha", sha}, {"os_image", image}, {"stage", "dc24h-rebrand-static-preflight"},
        {"active_display_files_checked", display.size()}, {"github_workflows_checked", std::size(workflows)},
        {"active_branding_and_api_name_strict", true}, {"passkey_origin_rpid_guards_present", true},
        {"legacy_systemd_conflict_and_marker_present", true}, {"stable_dns_service_user_and_data_paths_preserved", true},
        {"npm_and_repository_identity_checked", true}, {"historical_high_starter_provenance_retained", true},
        {"complete_final_sha_github_ci_verified", false}, {"artifact_zips_independently_hashed", false},
        {"stage_v_documentation_accepted", false}, {"owner_release_acceptance_recorded", false},
        {"release_tag_or_production_deployment_authorized", false}, {"status", "NO-GO"}
    };
}

} // namespace dc24h::twilight
