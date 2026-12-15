#include "beta_qualification.hpp"

#include <limits>
#include <regex>
#include <sstream>

namespace beta_test {
namespace {
constexpr std::array levels{"info", "low", "moderate", "high", "critical"};
constexpr auto registry = "https://registry.npmjs.org/";
constexpr std::array sections{"dependencies", "devDependencies"};

bool matches(const Json& value, const std::regex& pattern) {
    return value.is_string() && std::regex_match(value.get_ref<const std::string&>(), pattern);
}

bool starts_with(const Json& value, std::string_view prefix) {
    return value.is_string() && value.get_ref<const std::string&>().starts_with(prefix);
}
} // namespace

bool action_pin(const Json& value) {
    static const std::regex pattern(R"([A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+){1,2}@[0-9a-f]{40})");
    return matches(value, pattern);
}

bool npm_version(const Json& value) {
    static const std::regex pattern(R"([0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?)");
    return matches(value, pattern);
}

Json npm_audit(const Json& raw, std::string_view sha, std::string_view checkout, std::string_view image, int status) {
    require(hex_string(sha, 40) && sha == checkout && image == "debian-13" && status == 0,
            "Missing successful exact-head npm audit");
    const auto& findings = member(raw, "vulnerabilities");
    const auto& metadata = member(raw, "metadata");
    require(member(raw, "auditReportVersion") == 2 && member(raw, "error").is_null() &&
            findings.is_object() && metadata.is_object(), "Incomplete or failed npm audit response");
    const auto& counts = member(metadata, "vulnerabilities");
    require(counts.is_object() && counts.size() == levels.size() + 1 &&
            member(counts, "total").is_number_integer() && counts.at("total") == findings.size(),
            "Invalid npm advisory severity totals");

    Json observed = Json::object();
    for (const auto* level : levels) {
        observed[level] = 0;
    }
    for (const auto& finding : findings) {
        const auto& severity = member(finding, "severity");
        require(severity.is_string() && observed.contains(severity.get_ref<const std::string&>()),
                "Unrecognized or malformed npm advisory");
        auto& frequency = observed.at(severity.get_ref<const std::string&>());
        frequency = frequency.get<std::size_t>() + 1;
    }
    for (const auto* level : levels) {
        require(member(counts, level).is_number_integer() && counts.at(level) == observed.at(level),
                "npm advisory catalog does not match totals");
    }
    require(observed.at("high") == 0 && observed.at("critical") == 0,
            "Unreviewed high-severity production dependency advisory");
    return {{"schema", 1}, {"source_sha", sha}, {"os_image", image}, {"production_dependencies_audited", true},
            {"advisory_totals", observed}, {"unreviewed_high_or_critical", 0}, {"raw_advisories_exported", false},
            {"production_release_approved", false}};
}

Json supply_inventory(const fs::path& root, std::string_view sha, std::string_view image, std::string_view checkout) {
    require(hex_string(sha, 40) && sha == checkout && ubuntu_image(image), "Wrong-head or unexpected runner identity");
    const auto bytes = read_file(root / "webadmin/package-lock.json");
    const auto lock = Json::parse(bytes);
    const auto package = Json::parse(read_file(root / "webadmin/package.json"));
    const auto& packages = member(lock, "packages");
    const auto& top = member(packages, "");
    require(member(lock, "lockfileVersion") == 3 && member(lock, "name") == member(package, "name") &&
            member(lock, "version") == member(package, "version") && top.is_object(),
            "Missing immutable npm lock inventory");
    require(member(top, "name") == member(package, "name") && member(top, "version") == member(package, "version"),
            "Inconsistent npm package/lock candidate identity");
    std::size_t direct = 0;
    for (const auto* section : sections) {
        const auto& entries = member(package, section);
        require(entries.is_object() && entries == member(top, section), "Unreviewed direct package dependency drift");
        require(std::all_of(entries.begin(), entries.end(), npm_version), "Floating npm direct dependency");
        direct += entries.size();
    }
    static const std::regex integrity(R"(sha512-[A-Za-z0-9+/=]+)");
    Json components = Json::array();
    constexpr std::string_view modules = "node_modules/";
    for (const auto& [name, entry] : packages.items()) {
        if (name.empty()) {
            continue;
        }
        require(name.starts_with(modules) && npm_version(member(entry, "version")), "Unexpected npm lock entry");
        const auto& digest = member(entry, "integrity");
        require(starts_with(member(entry, "resolved"), registry) && matches(digest, integrity),
                "Missing authenticated npm registry package hash");
        components.push_back({{"package", name.substr(modules.size())}, {"version", entry.at("version")},
                              {"integrity_sha256", sha256(digest.get_ref<const std::string&>())}});
    }
    // A job-level local reusable workflow is resolved by GitHub at the
    // caller's own commit, not at a mutable tag. It must remain in this
    // workflow directory and all its external actions are audited below.
    static const std::regex uses(R"(^\s*(-?)\s*uses:\s*(\S+))");
    static const std::regex local_workflow(R"(\./\.github/workflows/[A-Za-z0-9][A-Za-z0-9_.-]*\.ya?ml)");
    std::set<std::string> actions, same_head_workflows;
    for (const auto& workflow : fs::directory_iterator(root / ".github/workflows")) {
        const auto extension = workflow.path().extension();
        if (extension != ".yml" && extension != ".yaml") {
            continue;
        }
        std::istringstream input(read_file(workflow.path()));
        for (std::string line; std::getline(input, line);) {
            std::smatch match;
            if (std::regex_search(line, match, uses)) {
                const auto reference = match[2].str();
                if (match[1].str().empty() && std::regex_match(reference, local_workflow)) {
                    const auto target = root / reference;
                    require(fs::is_regular_file(target) && !fs::is_symlink(target),
                            "Missing or non-regular same-head reusable workflow");
                    same_head_workflows.insert(reference);
                } else {
                    require(action_pin(reference), "Unpinned GitHub Action");
                    actions.insert(reference);
                }
            }
        }
    }
    require(!actions.empty() && !components.empty(), "Missing verifiable dependency inventory");
    return {{"schema", 1}, {"source_sha", sha}, {"os_image", image}, {"npm_lock_sha256", sha256(bytes)},
            {"npm_direct_dependencies", direct}, {"npm_transitive_locked_packages", components.size()},
            {"npm_registry_integrity_entries", components.size()},
            {"sbom_format", "npm-lockfile-v3-public-package-inventory-v1"},
            {"sbom_components", components}, {"pinned_actions", actions},
            {"same_head_workflows", same_head_workflows}, {"npm_advisories_checked_separately", true},
            {"codeql_checked_separately", true}, {"production_release_approved", false}};
}

std::string locked_npm_manifest(std::string_view manifest_bytes, std::string_view lock_bytes) {
    require(!manifest_bytes.empty() && !lock_bytes.empty(), "Missing npm manifest/lock");
    const auto manifest = Json::parse(manifest_bytes);
    const auto lock = Json::parse(lock_bytes);
    const auto& packages = member(lock, "packages");
    const auto& top = member(packages, "");
    require(manifest.is_object() && member(lock, "lockfileVersion") == 3 && member(lock, "requires") == true &&
            top.is_object() && member(manifest, "name") == member(lock, "name") &&
            member(manifest, "version") == member(lock, "version"), "npm manifest does not match v3 lock root");
    for (const auto* field : {"name", "version", "engines", "dependencies", "devDependencies"}) {
        require(member(top, field) == member(manifest, field), "npm manifest does not match v3 lock root");
    }
    static const std::regex exact(R"([0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?)");
    std::size_t direct = 0;
    for (const auto* section : sections) {
        const auto entries = manifest.value(section, Json::object());
        require(entries.is_object(), "Malformed npm dependency section");
        for (const auto& [name, version] : entries.items()) {
            require(matches(version, exact) && member(member(packages, "node_modules/" + name), "version") == version,
                    "Unpinned or mismatched direct npm dependency");
            ++direct;
        }
    }
    require(direct > 0, "Empty npm dependency inventory");
    static const std::regex integrity(R"(sha512-[A-Za-z0-9+/]+={0,2})");
    for (const auto& [name, entry] : packages.items()) {
        if (!name.empty()) {
            require(name.starts_with("node_modules/") && starts_with(member(entry, "resolved"), registry) &&
                    matches(member(entry, "integrity"), integrity),
                    "Unreviewed transitive npm source or missing SHA-512 integrity");
        }
    }
    return sha256(lock_bytes);
}

Json build_chain_audit(const Json& raw, std::string_view sha, std::string_view checkout, std::string_view image,
                       int status, std::string_view lock_bytes, std::string_view manifest) {
    const auto audit = npm_audit(raw, sha, checkout, image, status);
    const auto digest = locked_npm_manifest(manifest, lock_bytes);
    const auto lock = Json::parse(lock_bytes);
    bool dev = false;
    bool runtime = false;
    for (const auto& [name, entry] : lock.at("packages").items()) {
        if (name.starts_with("node_modules/")) {
            dev |= member(entry, "dev") == true;
            runtime |= member(entry, "dev") != true;
        }
    }
    require(dev && runtime, "Missing dev or runtime dependencies in the audited lockfile");
    return {{"schema", 1}, {"source_sha", sha}, {"os_image", image}, {"npm_lock_sha256", digest},
            {"runtime_and_build_chain_audited", true}, {"scope_enforced_by_invoking_npm", true},
            {"advisory_totals", audit.at("advisory_totals")}, {"unreviewed_high_or_critical", 0},
            {"dependency_exceptions", Json::array()}, {"raw_advisories_exported", false},
            {"production_release_approved", false}};
}

std::pair<Json, int> collect_full_audit(const fs::path& root, const fs::path& npm) {
    const TestDirectory capture("dc24h-audit");
    const auto report = capture.path / "npm.json";
    // The limit is set in the child before npm writes the private report.
    const auto result = command({"prlimit", "--fsize=" + std::to_string(max_audit_bytes), "--", npm.string(),
                                 "audit", "--include=dev", "--include=prod", "--audit-level=high", "--json"},
                                180s, root / "webadmin", {}, report);
    const auto size = fs::file_size(report);
    require(size > 0 && size < max_audit_bytes, "Missing or oversized full-dependency npm audit");
    return {Json::parse(read_file(report)), result.status};
}
} // namespace beta_test
