#pragma once

#include "beta_test_support.hpp"

#include <array>
#include <map>
#include <set>

namespace beta_test {
using QualificationCases = std::vector<std::pair<std::string, std::string>>;
QualificationCases qualification_junit(const fs::path& path);
Json ci_junit_summary(const fs::path& junit, std::string_view suite, std::string_view sha);
Json ci_ctest_selection_summary(const fs::path& junit, const fs::path& selection);
Json ci_timing_summary(const fs::path& ctest, const fs::path& browser, std::string_view image, std::string_view sha);
Json ci_provenance(const Json& report, std::string_view sha, std::string_view suite,
                   std::string_view image, std::string_view runner, std::string_view release);
Json sarif_gate(const std::vector<fs::path>& paths);

inline constexpr std::array bounded_cases{"adc.login.process", "adc.close.process",
    "transfers.protocol.process", "adcs.tls_security.process", "systemd.sandbox"};
inline constexpr std::array fault_cases{"transfers.protocol.process", "adc.login.process",
    "adc.close.process", "adcs.tls_security.process", "beta.04.stage4.recovery", "systemd.sandbox"};
inline constexpr std::array evidence_files{"beta06-authenticated-https.json", "beta06-restored-login.json",
    "beta06-previous-version-rollback.json", "stage4-endurance.json", "loopback-probes.json",
    "beta06-authenticated-gate.json"};
Json bounded_faults(const fs::path& junit, std::string_view sha, std::string_view image);
Json integrated_chaos(const fs::path& directory, const fs::path& junit, std::string_view sha,
                      std::string_view image);

extern const std::map<std::string, std::string> client_capabilities;
extern const std::map<std::string, std::string> client_pins;
using ClientStates = std::map<std::string, std::string>;
ClientStates junit_states(const fs::path& junit, const std::set<std::string>& required, bool browser = false);
ClientStates client_tests(const fs::path& junit);
void require_client_runner(std::string_view image, const Json& environment, std::string_view version);
Json client_evidence(const Json& client, const ClientStates& states, std::string_view image,
                     std::string_view sha, std::string_view checkout);
} // namespace beta_test
