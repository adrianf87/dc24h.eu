// Strict, redacted exact-head Chromium and matched restore qualification.
#include "ci_tool_common.hpp"

#include <array>
#include <iostream>

namespace {
using ci_tool::Json;
constexpr std::array restore_flags{
    "old_browser_cookie_refused", "fresh_password_totp_login_accepted",
    "fresh_private_summary_accepted", "replay_ledger_preserved",
    "revoked_passkey_catalog_restored", "revoked_passkey_login_options_refused",
    "restored_browser_password_passkey_accepted", "restored_browser_summary_accepted",
    "restored_browser_assertion_replay_refused",
    "restored_browser_revoke_invalidated_session",
    "revoked_passkey_persisted_after_restart", "real_browser_webauthn_exercised"};
constexpr std::array browser_cases{
    "real virtual authenticator authenticates after fresh private-file restore and refuses replay",
    "a new password plus TOTP login invalidates the prior sibling view in EN and PL"};

void bound(const Json& value, const std::string& sha, const std::string& image) {
    ci_tool::require(value.is_object() && value.value("schema", Json()) == 1 &&
                     value.value("source_sha", Json()) == sha &&
                     value.value("os_image", Json()) == image,
                     "Missing or wrong-head recovery/authentication evidence");
}

Json evaluate(const Json& restore, const Json& auth, const ci_tool::XmlDocument& browser,
              const std::string& sha, const std::string& image) {
    ci_tool::require(ci_tool::valid_sha(sha, true) && ci_tool::ubuntu_image(image),
                     "Invalid source SHA or Ubuntu image");
    bound(restore, sha, image);
    ci_tool::require(restore.value("evidence", Json()) ==
                         "fresh-mariadb-five-store-real-reauth" &&
                     restore.value("production_recovery_claim", Json()) == false,
                     "Invalid private recovery evidence");
    for (const char* flag : restore_flags)
        ci_tool::require(restore.contains(flag) && restore.at(flag).is_boolean() &&
                         restore.at(flag) == true,
                         "Required restored browser proof missing");
    bound(auth, sha, image);
    ci_tool::require(auth.value("ci_regression_gate_passed", Json()) == true &&
                     auth.value("production_capacity_claim", Json()) == false,
                     "Invalid matched C++/Node/Apache authentication gate");
    for (const char* expected : browser_cases) {
        unsigned matched = 0;
        for (const auto index : browser.cases()) {
            const auto& testcase = browser.nodes[index];
            auto name = testcase.attrs.find("name");
            if (name == testcase.attrs.end() || name->second != expected) continue;
            ++matched;
            ci_tool::require(!browser.child_tag(index, "failure") &&
                             !browser.child_tag(index, "error") &&
                             !browser.child_tag(index, "skipped"),
                             "Required browser case failed, errored or skipped");
            auto time = testcase.attrs.find("time");
            ci_tool::require(time != testcase.attrs.end(), "Missing browser duration");
            std::size_t consumed = 0;
            const double seconds = std::stod(time->second, &consumed);
            ci_tool::require(consumed == time->second.size() && std::isfinite(seconds) &&
                             seconds > 0, "Invalid browser duration");
        }
        ci_tool::require(matched == 1, "Missing or duplicate required browser case");
    }
    return {{"schema", 1}, {"source_sha", sha}, {"os_image", image},
        {"evidence", "isolated-chromium-and-matched-cpp-node-mariadb-private-restore"},
        {"required_browser_cases", browser_cases.size()},
        {"restored_private_components", 5}, {"mariadb_schema", 11},
        {"ci_regression_gate_passed", true}, {"physical_authenticator_tested", false},
        {"offline_catalog_authenticity_proven", false},
        {"production_recovery_claim", false}};
}
} // namespace

int main(int argc, char** argv) {
    try {
        const auto args = ci_tool::arguments(argc, argv,
            {"--restore", "--auth", "--browser", "--sha", "--os-image", "--output"});
        const auto result = evaluate(ci_tool::read_json(args.at("--restore"), 65536),
            ci_tool::read_json(args.at("--auth"), 65536),
            ci_tool::XmlDocument(ci_tool::read_file(args.at("--browser"), 1048576)),
            args.at("--sha"), args.at("--os-image"));
        ci_tool::write_exclusive(args.at("--output"), result);
        std::cout << "Verified isolated Stage II Chromium + matched C++/Node/MariaDB evidence\n";
        return 0;
    } catch (const std::exception&) {
        std::cerr << "Stage II evidence refused; private details suppressed\n";
        return 2;
    }
}
