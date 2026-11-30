#pragma once

#include "ci_evidence_policy.hpp"

namespace ci_npm {
using ci_evidence::Json;

constexpr std::array levels{"info", "low", "moderate", "high", "critical"};

inline Json audit_evaluate(const Json& raw, const std::string& sha,
                           const std::string& checked, const std::string& image,
                           int audit_exit) {
    using namespace ci_evidence;
    ci_tool::require(ci_tool::valid_sha(sha) && sha == checked && image == "debian-13" &&
                     audit_exit == 0, "Missing successful exact-head npm audit");
    const auto vulnerabilities = get(raw, "vulnerabilities");
    const auto metadata = get(raw, "metadata");
    const auto counts = get(metadata, "vulnerabilities");
    ci_tool::require(raw.is_object() && get(raw, "auditReportVersion") == 2 &&
        get(raw, "error").is_null() && vulnerabilities.is_object() &&
        metadata.is_object() && counts.is_object() && counts.size() == 6 &&
        counts.contains("total"), "Incomplete or failed npm audit response");
    Json totals = Json::object();
    std::int64_t sum = 0;
    for (const char* level : levels) {
        const auto value = get(counts, level);
        ci_tool::require(integer(value), "Invalid npm advisory severity totals");
        totals[level] = value;
        sum += value.get<std::int64_t>();
    }
    ci_tool::require(integer(counts.at("total")) && counts.at("total") == sum,
                     "Invalid npm advisory severity totals");
    Json observed = {{"info", 0}, {"low", 0}, {"moderate", 0},
                     {"high", 0}, {"critical", 0}};
    for (auto it = vulnerabilities.begin(); it != vulnerabilities.end(); ++it) {
        const auto severity = get(it.value(), "severity");
        ci_tool::require(severity.is_string() && observed.contains(severity.get<std::string>()),
                         "Unrecognized or malformed npm advisory");
        ++observed[severity.get<std::string>()].get_ref<Json::number_integer_t&>();
    }
    ci_tool::require(vulnerabilities.size() == static_cast<std::size_t>(sum) &&
                     totals == observed, "npm advisory catalog does not match totals");
    ci_tool::require(totals.at("high") == 0 && totals.at("critical") == 0,
                     "Unreviewed high-severity production dependency advisory");
    return {{"schema", 1}, {"source_sha", sha}, {"os_image", image},
            {"production_dependencies_audited", true}, {"advisory_totals", totals},
            {"unreviewed_high_or_critical", 0}, {"raw_advisories_exported", false},
            {"production_release_approved", false}};
}

inline std::string locked_manifest(const std::string& manifest_data,
                                    const std::string& lock_data) {
    using namespace ci_evidence;
    static const std::regex version("[0-9]+\\.[0-9]+\\.[0-9]+(?:-[0-9A-Za-z.-]+)?");
    static const std::regex integrity("sha512-[A-Za-z0-9+/]+={0,2}");
    ci_tool::require(!manifest_data.empty() && !lock_data.empty(), "Missing npm manifest/lock");
    const auto manifest = Json::parse(manifest_data), lock = Json::parse(lock_data);
    const auto packages = get(lock, "packages");
    const auto lock_root = get(packages, "");
    ci_tool::require(manifest.is_object() && lock.is_object() && packages.is_object() &&
        lock_root.is_object() && get(lock, "lockfileVersion") == 3 &&
        boolean(lock, "requires", true) && get(manifest, "name") == get(lock, "name") &&
        get(manifest, "version") == get(lock, "version"),
        "npm manifest does not match v3 lock root");
    for (const char* field : {"name", "version", "engines", "dependencies", "devDependencies"})
        ci_tool::require(get(lock_root, field) == get(manifest, field),
                         "npm root dependency lock differs from manifest");
    bool has_direct = false;
    for (const char* section : {"dependencies", "devDependencies"}) {
        auto direct = get(manifest, section);
        if (direct.is_null()) direct = Json::object();
        ci_tool::require(direct.is_object(), "Malformed npm dependency section");
        for (auto it = direct.begin(); it != direct.end(); ++it) {
            has_direct = true;
            const auto package = get(packages, ("node_modules/" + it.key()).c_str());
            ci_tool::require(match(it.value(), version) && package.is_object() &&
                             get(package, "version") == it.value(),
                             "Unpinned or mismatched direct npm dependency");
        }
    }
    ci_tool::require(has_direct, "Empty npm dependency inventory");
    for (auto it = packages.begin(); it != packages.end(); ++it) {
        if (it.key().empty()) continue;
        const auto value = it.value();
        ci_tool::require(it.key().starts_with("node_modules/") && value.is_object() &&
            str(get(value, "resolved")).starts_with("https://registry.npmjs.org/") &&
            match(get(value, "integrity"), integrity),
            "Unreviewed transitive npm source or missing SHA-512 integrity");
    }
    return sha256(lock_data);
}

inline Json build_evaluate(const Json& audit_raw, const std::string& sha,
                            const std::string& checked, const std::string& image,
                            int exit_code, const std::string& lock_data,
                            const std::string& manifest_data) {
    using namespace ci_evidence;
    const auto audit = audit_evaluate(audit_raw, sha, checked, image, exit_code);
    const auto lock_sha = locked_manifest(manifest_data, lock_data);
    const auto packages = get(Json::parse(lock_data), "packages");
    bool dev = false, runtime = false;
    for (auto it = packages.begin(); it != packages.end(); ++it) {
        if (!it.key().starts_with("node_modules/") || !it.value().is_object()) continue;
        const auto flag = get(it.value(), "dev");
        if (flag.is_boolean() && flag == true) dev = true;
        else runtime = true;
    }
    ci_tool::require(dev && runtime, "Missing dev or runtime dependencies in audited lockfile");
    return {{"schema", 1}, {"source_sha", sha}, {"os_image", image},
            {"npm_lock_sha256", lock_sha}, {"runtime_and_build_chain_audited", true},
            {"scope_enforced_by_invoking_npm", true},
            {"advisory_totals", audit.at("advisory_totals")},
            {"unreviewed_high_or_critical", 0}, {"dependency_exceptions", Json::array()},
            {"raw_advisories_exported", false}, {"production_release_approved", false}};
}
} // namespace ci_npm
