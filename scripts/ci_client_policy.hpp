#pragma once

#include "ci_evidence_policy.hpp"

#include <memory>

namespace ci_client {
using ci_evidence::Json;
namespace fs = ci_tool::fs;

inline const std::map<std::string, std::string> pins{
    {"ubuntu-22.04", "1.22.1-3"}, {"ubuntu-24.04", "1.23.1-1build2"},
    {"ubuntu-26.04", "1.23.1-1.1"}};
inline const std::map<std::string, std::string> capabilities{
    {"adc_guest_login", "adc.ncdc"}, {"adcs_guest_login", "adcs.ncdc"},
    {"adc_adcs_registered_password", "accounts.adc_authentication.process"},
    {"adc_tth_search", "adc.tth.ncdc"}, {"adcs_tth_search", "adcs.tth.ncdc"},
    {"adc_active_passive", "adc.activepassive.ncdc"},
    {"adcs_active_passive", "adcs.activepassive.ncdc"},
    {"adc_capability_negotiation", "adc.capabilities.ncdc"},
    {"adcs_capability_negotiation", "adcs.capabilities.ncdc"},
    {"adc_ctm", "adc.ctm.ncdc"}, {"adcs_ctm", "adcs.ctm.ncdc"},
    {"adc_rcm", "adc.rcm.ncdc"}, {"adcs_rcm", "adcs.rcm.ncdc"},
    {"adc_ctm_tls_peer", "adc.ctm.adcs.ncdc"},
    {"adcs_ctm_tls_peer", "adcs.ctm.adcs.ncdc"},
    {"adc_rcm_tls_peer", "adc.rcm.adcs.ncdc"},
    {"adcs_rcm_tls_peer", "adcs.rcm.adcs.ncdc"},
    {"adc_search_permission_refusal", "adc.searchsecurity.ncdc"},
    {"adcs_search_permission_refusal", "adcs.searchsecurity.ncdc"},
    {"adc_transfer_token_scope", "adc.tokens.ncdc"},
    {"adcs_transfer_token_scope", "adcs.tokens.ncdc"},
    {"adc_transfer_limit_refusal", "adc.transferlimits.ncdc"},
    {"adcs_transfer_limit_refusal", "adcs.transferlimits.ncdc"},
    {"adc_transfer_error_recovery", "adc.transfererrors.ncdc"},
    {"adcs_transfer_error_recovery", "adcs.transfererrors.ncdc"}};
inline const std::map<std::string, std::vector<std::string>> patches08{
    {"0.8.1", {"adc.ncdc", "adcs.ncdc", "adc.capabilities.ncdc", "adcs.capabilities.ncdc"}},
    {"0.8.2", {"adc.login.process", "accounts.adc_authentication.process",
               "adc.sup.ncdc", "adc.inf.ncdc", "adc.identity.ncdc"}},
    {"0.8.3", {"adc.sch.process", "adc.ctm.process", "adc.rcm.process",
               "adc.activepassive.ncdc", "adcs.activepassive.ncdc",
               "adc.searchsecurity.ncdc", "adcs.searchsecurity.ncdc",
               "adc.transferlimits.ncdc", "adcs.transferlimits.ncdc",
               "adc.transfererrors.ncdc", "adcs.transfererrors.ncdc"}},
    {"0.8.4", {"adcs.process", "adcs.tls_security.process",
               "adc.ctm.adcs.ncdc", "adcs.ctm.adcs.ncdc",
               "adc.rcm.adcs.ncdc", "adcs.rcm.adcs.ncdc"}}};
inline const std::map<std::string, std::vector<std::string>> patches09{
    {"0.9.1", {"adc.ncdc", "adcs.ncdc", "adc.capabilities.ncdc",
               "adcs.capabilities.ncdc", "adc.sup.ncdc", "adc.inf.ncdc",
               "adc.identity.ncdc", "accounts.adc_authentication.process"}},
    {"0.9.2", {"accounts.adc_authentication.process"}},
    {"0.9.3", {"adc.sch.process", "adc.res.process", "adc.ctm.process",
               "adc.rcm.process", "adc.transfererrors.ncdc", "adcs.transfererrors.ncdc"}},
    {"0.9.4", {"adcs.tls_security.process", "adcs.process",
               "adcs.ctm.adcs.ncdc", "adcs.rcm.adcs.ncdc"}}};

inline void require_hosted_runner(const std::string& image, const Json& environment,
                                  const std::string& version) {
    using ci_evidence::get;
    ci_tool::require(pins.contains(image) && get(environment, "GITHUB_ACTIONS") == "true" &&
        get(environment, "RUNNER_ENVIRONMENT") == "github-hosted" &&
        get(environment, "RUNNER_OS") == "Linux" && version == image.substr(7),
        "External client evidence requires matching GitHub-hosted Ubuntu");
}

inline Json collect_tests(const std::string& xml, const std::set<std::string>& allowed) {
    const ci_tool::XmlDocument junit(xml);
    std::set<std::string> seen;
    Json states = Json::object();
    for (const auto index : junit.cases()) {
        const auto& node = junit.nodes[index];
        const auto it = node.attrs.find("name");
        const auto name = it == node.attrs.end() ? "" : it->second;
        ci_tool::require(seen.insert(name).second, "Duplicate CTest test case");
        if (!allowed.contains(name)) continue;
        const auto status = node.attrs.find("status");
        const auto time = node.attrs.find("time");
        bool passed = status == node.attrs.end() || status->second == "run" ||
            status->second == "passed";
        if (time == node.attrs.end()) passed = false;
        else try {
            std::size_t consumed = 0;
            const double seconds = std::stod(time->second, &consumed);
            passed &= consumed == time->second.size() && std::isfinite(seconds) && seconds >= 0;
        } catch (const std::exception&) { passed = false; }
        for (const char* child : {"failure", "error", "skipped"})
            if (junit.child_tag(index, child)) passed = false;
        states[name] = passed ? "passed" : "failed";
    }
    return states;
}
inline Json collect_tests(const std::string& xml) {
    std::set<std::string> required;
    for (const auto& [capability, name] : capabilities) {
        (void)capability;
        required.insert(name);
    }
    return collect_tests(xml, required);
}
inline Json produce(const std::string& image, const std::string& sha,
                    const std::string& checked, const Json& client, const Json& states) {
    using namespace ci_evidence;
    ci_tool::require(ci_tool::valid_sha(sha) && ci_tool::valid_sha(checked) && sha == checked,
                     "Wrong-head or invalid source SHA");
    const auto pin = pins.find(image);
    ci_tool::require(pin != pins.end() && get(client, "package") == "ncdc" &&
        get(client, "version") == pin->second,
        "Unverified client package/version identity");
    for (const char* key : {"package_sha256", "executable_sha256"})
        ci_tool::require(hex64(get(client, key)), "No verified client package/executable digest");
    Json ncdc = Json::object();
    for (const auto& [capability, test] : capabilities) {
        const auto state = get(states, test.c_str());
        const auto result = state.is_string() ? state : Json("not_executed");
        ncdc[capability] = {{"state", result}, {"test", test}};
        ci_tool::require(result == "passed", "Required real ncdc process evidence is incomplete");
    }
    return {{"schema", 1}, {"source_sha", sha}, {"os_image", image},
        {"git_checkout_head_verified", true}, {"client", client},
        {"capabilities", {{"ncdc", ncdc},
            {"DC++", {{"state", "untested"}, {"reason", "no executable client fixture"}}},
            {"AirDC++", {{"state", "untested"}, {"reason", "no executable client fixture"}}}}},
        {"result", "passed"},
        {"scope", "synthetic hosted Ubuntu; not third-party interoperability certification"}};
}

inline Json verify08(const std::string& xml, const Json& prior,
                     const std::string& sha, const std::string& image) {
    using namespace ci_evidence;
    ci_tool::require(ci_tool::valid_sha(sha) && pins.contains(image) && prior.is_object(),
                     "Invalid source SHA, Ubuntu image or client evidence");
    ci_tool::require(get(prior, "schema") == 1 && get(prior, "result") == "passed" &&
        get(prior, "source_sha") == sha && get(prior, "os_image") == image &&
        boolean(prior, "git_checkout_head_verified", true),
        "Missing failed or wrong-head independent client evidence");
    const auto client = get(prior, "client");
    ci_tool::require(get(client, "package") == "ncdc" &&
        get(client, "version") == pins.at(image) &&
        hex64(get(client, "package_sha256")) && hex64(get(client, "executable_sha256")),
        "Unpinned independent client binary or hash");
    const auto clients = get(prior, "capabilities");
    ci_tool::require(exact_keys(clients, {"ncdc", "DC++", "AirDC++"}),
                     "Unknown or missing external client matrix");
    std::set<std::string> names;
    for (const auto& [capability, test] : capabilities) {
        (void)capability;
        names.insert(test);
    }
    for (const auto& [patch, tests] : patches08) {
        (void)patch;
        names.insert(tests.begin(), tests.end());
    }
    const auto states = collect_tests(xml, names);
    const auto ncdc = get(clients, "ncdc");
    ci_tool::require(ncdc.is_object() && ncdc.size() == capabilities.size(),
                     "Incomplete ncdc capability inventory");
    for (const auto& [capability, name] : capabilities)
        ci_tool::require(get(ncdc, capability.c_str()) ==
            Json{{"state", "passed"}, {"test", name}} && get(states, name.c_str()) == "passed",
            "Missing or forged ncdc process case");
    for (const char* external : {"DC++", "AirDC++"})
        ci_tool::require(get(clients, external) ==
            Json{{"state", "untested"}, {"reason", "no executable client fixture"}},
            "Unexecuted external client advertised as verified");
    Json patches = Json::object();
    for (const auto& [patch, tests] : patches08) {
        for (const auto& name : tests)
            ci_tool::require(get(states, name.c_str()) == "passed",
                             "Stage I required CTest case missing/failed");
        patches[patch] = {{"state", "passed"}, {"tests", tests}};
    }
    const auto missing = Json{{"state", "not_executed"}, {"version", nullptr},
        {"reason", "no version-pinned executable and process CTest evidence on this hosted image"}};
    return {{"schema", 1}, {"source_sha", sha}, {"os_image", image},
        {"scope", "synthetic GitHub-hosted Ubuntu; not physical client or production certification"},
        {"ncdc_package_version", client.at("version")},
        {"ncdc_executable_sha256", client.at("executable_sha256")},
        {"ncdc_package_sha256", client.at("package_sha256")},
        {"additional_native_clients", {{"DC++", missing}, {"AirDC++", missing}}},
        {"patches", patches}, {"result", "passed"}};
}

inline Json verify09(const std::string& xml, const Json& client,
                     const std::string& sha, const std::string& image) {
    using namespace ci_evidence;
    ci_tool::require(ci_tool::valid_sha(sha) && pins.contains(image),
                     "Invalid exact-head SHA or Ubuntu image");
    const auto prior = verify08(xml, client, sha, image);
    std::set<std::string> required;
    for (const auto& [patch, tests] : patches09) {
        (void)patch;
        required.insert(tests.begin(), tests.end());
    }
    const auto states = collect_tests(xml, required);
    Json patches = Json::object();
    for (const auto& [patch, tests] : patches09) {
        for (const auto& test : tests)
            ci_tool::require(get(states, test.c_str()) == "passed",
                             "Missing beta-0.9 process test");
        patches[patch] = {{"state", "process_cases_passed"}, {"tests", tests}};
    }
    for (auto it = prior.at("additional_native_clients").begin();
         it != prior.at("additional_native_clients").end(); ++it)
        ci_tool::require(get(it.value(), "state") == "not_executed",
                         "Unexecuted external client represented as successful");
    return {{"schema", 1}, {"source_sha", sha}, {"os_image", image},
        {"scope", "synthetic GitHub-hosted Ubuntu with real pinned ncdc; not hardware or production certification"},
        {"primary_executed_client", {{"name", "ncdc"},
            {"version", prior.at("ncdc_package_version")},
            {"package_sha256", prior.at("ncdc_package_sha256")},
            {"executable_sha256", prior.at("ncdc_executable_sha256")}}},
        {"additional_clients", {
            {"DC++", {{"state", "not_executed"}, {"reason", "native Windows binary not in hosted Ubuntu fixture"}}},
            {"AirDC++", {{"state", "not_executed"}, {"reason", "no pinned executable process fixture"}}},
            {"EiskaltDC++", {{"state", "candidate_only"},
                {"reason", "Ubuntu daemon executable, ADC/ADCS compatibility not yet exercised by a pinned process fixture"}}}}},
        {"patches", patches},
        {"limitations", Json::array({"independent second client not executed",
            "restart-only account snapshot; no live SQL revocation",
            "same-host transport cases cannot qualify external NAT reachability",
            "client-side hostname/SNI trust; no claim of server-side SNI allowlist"})},
        {"stage1_complete", false}, {"result", "partial_evidence_only"}};
}

inline std::string file_sha256(const fs::path& path) {
    std::ifstream file(path, std::ios::binary);
    ci_tool::require(static_cast<bool>(file), "Missing package executable or downloaded archive");
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    ci_tool::require(context && EVP_DigestInit_ex(context.get(), EVP_sha256(), nullptr) == 1,
                     "Cannot initialize package SHA-256");
    std::array<char, 65536> buffer{};
    while (file.read(buffer.data(), buffer.size()) || file.gcount() > 0)
        ci_tool::require(EVP_DigestUpdate(context.get(), buffer.data(),
                         static_cast<std::size_t>(file.gcount())) == 1,
                         "Cannot hash package bytes");
    ci_tool::require(!file.bad(), "Cannot read package bytes");
    unsigned char result[EVP_MAX_MD_SIZE];
    unsigned length = 0;
    ci_tool::require(EVP_DigestFinal_ex(context.get(), result, &length) == 1 && length == 32,
                     "Cannot finalize package SHA-256");
    std::ostringstream hex;
    hex << std::hex << std::setfill('0');
    for (unsigned i = 0; i < length; ++i) hex << std::setw(2) << static_cast<unsigned>(result[i]);
    return hex.str();
}
inline std::string checked_command(const std::vector<std::string>& args,
                                   const fs::path& directory = {}) {
    const auto result = ci_evidence::command(args, directory, 45, 1024 * 1024);
    ci_tool::require(result.code == 0, "Exact pinned package command failed");
    return ci_evidence::trim(result.output);
}
inline std::string package_sha256(const std::string& version) {
    const auto description = checked_command({"apt-cache", "show", "--no-all-versions",
                                              "ncdc=" + version});
    const std::regex pattern("^SHA256: ([0-9a-f]{64})$", std::regex_constants::multiline);
    std::vector<std::string> digests;
    for (auto it = std::sregex_iterator(description.begin(), description.end(), pattern);
         it != std::sregex_iterator(); ++it) digests.push_back((*it)[1]);
    ci_tool::require(digests.size() == 1, "Missing or ambiguous authenticated apt digest");
    std::string name = "/tmp/beta07-ncdc-package-XXXXXX";
    char* path = ::mkdtemp(name.data());
    ci_tool::require(path != nullptr, "Cannot create isolated package staging directory");
    const fs::path root(path);
    struct Cleanup { fs::path path; ~Cleanup() { std::error_code ignored; fs::remove_all(path, ignored); } } cleanup{root};
    checked_command({"apt-get", "download", "ncdc=" + version}, root);
    std::vector<fs::path> packages;
    for (const auto& file : fs::directory_iterator(root))
        if (file.path().filename().string().starts_with("ncdc_") &&
            file.path().extension() == ".deb" && fs::is_regular_file(file.symlink_status()))
            packages.push_back(file.path());
    ci_tool::require(packages.size() == 1, "Expected exactly one downloaded ncdc package");
    const auto calculated = file_sha256(packages[0]);
    ci_tool::require(calculated == digests[0], "ncdc package digest differs from apt index");
    return calculated;
}
inline Json verify_ncdc(const std::string& image) {
    ci_tool::require(pins.contains(image), "Unsupported runner image");
    const auto installed = checked_command({"dpkg-query", "-W", "-f=${Version}", "ncdc"});
    ci_tool::require(installed == pins.at(image), "ncdc version drift on hosted Ubuntu");
    checked_command({"dpkg", "--verify", "ncdc"});
    const auto path = checked_command({"readlink", "-f", "/usr/bin/ncdc"});
    ci_tool::require(path.starts_with("/usr/") && fs::is_regular_file(path),
                     "Unexpected installed third-party client path");
    return {{"package", "ncdc"}, {"version", installed},
        {"package_sha256", package_sha256(installed)},
        {"executable_sha256", file_sha256(path)}};
}
} // namespace ci_client
