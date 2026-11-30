#pragma once

#include "ci_perf_policy.hpp"
#include "ci_npm_policy.hpp"
#include "ci_stage1_policy.hpp"
#include "ci_fault_policy.hpp"

namespace ci_release {
using ci_evidence::Json;
namespace fs = ci_tool::fs;
constexpr std::array images{"ubuntu-22.04", "ubuntu-24.04", "ubuntu-26.04"};
// Included by release-gate fixtures that do not all inspect APT provenance.
// Keep -Werror strict while avoiding GCC 11/12 -Wunused-variable here.
[[maybe_unused]] constexpr std::array required_apt{"g++", "cmake", "libssl-dev", "libmariadb-dev",
    "libgcrypt20-dev", "libutf8proc-dev", "openssl", "ncdc"};

inline Json report(const fs::path& base, const std::string& name, const std::string& sha,
                   const std::string& image, bool optional_image = false,
                   const std::vector<std::string>& required = {}) {
    using namespace ci_evidence;
    const auto value = read_json(base / name, 262144);
    ci_tool::require(value.is_object() && get(value, "schema") == 1 &&
        get(value, "source_sha") == sha &&
        (optional_image || get(value, "os_image") == image),
        "Wrong-head or wrong-image candidate report");
    for (const auto& field : required)
        ci_tool::require(value.contains(field), "Missing candidate evidence field");
    return value;
}
inline void metadata(const fs::path& checkout,
                     const std::map<std::string, std::vector<std::string>>& required) {
    for (const auto& [name, fragments] : required) {
        const auto content = ci_evidence::read(checkout / name, 8 * 1024 * 1024);
        for (const auto& fragment : fragments)
            ci_tool::require(content.find(fragment) != std::string::npos,
                             "missing release-candidate metadata or risk register");
    }
}
inline Json npm_identity(const fs::path& root, const std::string& version) {
    using namespace ci_evidence;
    const auto manifest = read_json(root / "webadmin/package.json");
    const auto lock = read_json(root / "webadmin/package-lock.json");
    const auto locked_root = get(get(lock, "packages"), "");
    ci_tool::require(get(manifest, "version") == version && get(lock, "version") == version &&
        get(locked_root, "version") == version &&
        get(manifest, "name") == get(lock, "name") &&
        get(manifest, "name") == get(locked_root, "name"),
        "Unaligned npm release-candidate metadata");
    return manifest;
}
inline bool keys_match(const Json& value, const auto& expected) {
    if (!value.is_object() || value.size() != expected.size()) return false;
    for (const auto* name : expected) if (!value.contains(name)) return false;
    return true;
}
inline bool digest(const Json& object, const char* key) {
    return ci_evidence::hex64(ci_evidence::get(object, key));
}
inline void audit_evidence(const Json& audit, const std::string& lock) {
    using namespace ci_evidence;
    ci_tool::require(get(audit, "npm_lock_sha256") == lock &&
        boolean(audit, "runtime_and_build_chain_audited", true) &&
        boolean(audit, "scope_enforced_by_invoking_npm", true) &&
        integer(get(audit, "unreviewed_high_or_critical")) &&
        get(audit, "unreviewed_high_or_critical") == 0 &&
        get(audit, "dependency_exceptions") == Json::array() &&
        boolean(audit, "raw_advisories_exported", false),
        "missing runtime or build-chain advisory evidence");
}
} // namespace ci_release
