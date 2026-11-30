#pragma once

#include "ci_evidence_policy.hpp"

namespace ci_fault {
using ci_evidence::Json;
constexpr std::array required{
    "adc.login.process", "adc.close.process", "transfers.protocol.process",
    "adcs.tls_security.process", "systemd.sandbox"};
constexpr double maximum_seconds = 240.0;

inline Json evaluate(const ci_tool::XmlDocument& junit, const std::string& sha,
                     const std::string& image) {
    ci_tool::require(ci_tool::valid_sha(sha) && ci_tool::ubuntu_image(image),
                     "Wrong-head or unapproved runner");
    const auto cases = junit.cases();
    std::set<std::string> names;
    Json durations = Json::object();
    for (const auto index : cases) {
        const auto& node = junit.nodes[index];
        auto it = node.attrs.find("name");
        ci_tool::require(it != node.attrs.end() && names.insert(it->second).second,
                         "Missing or duplicate required fault test");
        if (std::find(required.begin(), required.end(), it->second) == required.end()) continue;
        ci_tool::require(!junit.child_tag(index, "failure") && !junit.child_tag(index, "error") &&
                         !junit.child_tag(index, "skipped"),
                         "Required bounded fault test did not pass");
        auto time = node.attrs.find("time");
        ci_tool::require(time != node.attrs.end(), "Missing bounded fault duration");
        std::size_t used = 0;
        const auto seconds = std::stod(time->second, &used);
        ci_tool::require(used == time->second.size() && std::isfinite(seconds) &&
                         seconds >= 0 && seconds <= maximum_seconds,
                         "Fault test exceeded predeclared terminal bound");
        durations[it->second] = std::round(seconds * 1000) / 1000;
    }
    for (const char* name : required)
        ci_tool::require(names.contains(name) && durations.contains(name),
                         "Incomplete fault duration evidence");
    return {{"schema", 1}, {"source_sha", sha}, {"os_image", image},
            {"required_cases", required}, {"case_seconds", durations},
            {"case_terminal_bound_seconds", maximum_seconds},
            {"all_required_fault_cases_passed", true},
            {"read_only_aggregate_evidence", true}, {"production_sla_claim", false}};
}
} // namespace ci_fault
