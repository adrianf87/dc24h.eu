// Test-only adapter: compile exactly one production implementation per binary.
// Validates synthetic policy inputs through C++ itself, never a Python replica.
#define main production_gate_entrypoint
#if CI_EVIDENCE_GATE == 1
#include "../scripts/beta07_npm_audit_gate.cpp"
#elif CI_EVIDENCE_GATE == 2
#include "../scripts/beta09_fuzz_envelope.cpp"
#elif CI_EVIDENCE_GATE == 3
#include "../scripts/beta08_build_chain_audit.cpp"
#elif CI_EVIDENCE_GATE == 4
#include "../scripts/beta09_security_envelope.cpp"
#elif CI_EVIDENCE_GATE == 5
#include "../scripts/beta07_release_candidate_gate.cpp"
#elif CI_EVIDENCE_GATE == 6
#include "../scripts/beta09_release_candidate_gate.cpp"
#elif CI_EVIDENCE_GATE == 7
#include "../scripts/beta07_stage1_completion_gate.cpp"
#elif CI_EVIDENCE_GATE == 8
#include "../scripts/beta08_transport_evidence.cpp"
#elif CI_EVIDENCE_GATE == 9
#include "../scripts/beta08_release_candidate_gate.cpp"
#elif CI_EVIDENCE_GATE == 10
#include "../scripts/beta07_bounded_fault_gate.cpp"
#elif CI_EVIDENCE_GATE == 11
#include "../scripts/beta07_client_evidence.cpp"
#elif CI_EVIDENCE_GATE == 12
#include "../scripts/beta08_stage1_gate.cpp"
#elif CI_EVIDENCE_GATE == 13
#include "../scripts/beta09_stage1_gate.cpp"
#elif CI_EVIDENCE_GATE == 14
#include "../scripts/beta08_fuzz_smoke.cpp"
#elif CI_EVIDENCE_GATE == 15
#include "../scripts/beta09_stage2_auth_proposal.cpp"
#elif CI_EVIDENCE_GATE == 16
#include "../scripts/dc24h_stage6_preflight.cpp"
#elif CI_EVIDENCE_GATE == 17
#include "../scripts/public_stage2_preflight.cpp"
#elif CI_EVIDENCE_GATE == 18
#include "../scripts/remote_pilot_check.cpp"
#elif CI_EVIDENCE_GATE == 19
#include "../scripts/stage4_endurance_gate.cpp"
#elif CI_EVIDENCE_GATE == 20
#include "../scripts/stage4_vps_preflight.cpp"
#else
#error "Unknown synthetic evidence fixture"
#endif
#undef main

#include <iostream>

int main() {
    try {
        using ci_tool::Json;
        const Json q = Json::parse(std::cin);
        Json result;
#if CI_EVIDENCE_GATE == 1
        result = ci_npm::audit_evaluate(q.at("audit"), q.at("sha"), q.at("checked"),
            q.at("image"), q.at("exit"));
#elif CI_EVIDENCE_GATE == 2
        result = evaluate(q.at("sha"), q.at("records"), q.at("image"));
#elif CI_EVIDENCE_GATE == 3
        if (q.value("action", "evaluate") == "locked")
            result = {{"sha256", ci_npm::locked_manifest(q.at("manifest"), q.at("lock"))}};
        else result = ci_npm::build_evaluate(q.at("audit"), q.at("sha"), q.at("checked"),
            q.at("image"), q.at("exit"), q.at("lock"), q.at("manifest"));
#elif CI_EVIDENCE_GATE == 4
        result = evaluate(q.at("sha"), q.at("image"), q.at("adc"), q.at("https"),
            q.at("transport"), q.at("fault"), q.at("provenance"));
#elif CI_EVIDENCE_GATE == 5
        result = evaluate(q.at("manifest"), q.at("sha"), q.at("reports").get<std::string>(),
            q.at("root").get<std::string>());
#elif CI_EVIDENCE_GATE == 6
        result = evaluate(q.at("root").get<std::string>(), q.at("sha"),
            q.at("reports").get<std::string>(), q.at("hardening").get<std::string>(),
            q.value("github", Json()));
#elif CI_EVIDENCE_GATE == 7
        result = ci_stage1::evaluate(q.at("manifest"), q.at("sha"));
#elif CI_EVIDENCE_GATE == 8
        result = evaluate(q.at("sha"), q.at("image"), q.at("adc").get<std::string>(),
            q.at("https").get<std::string>(), q.at("summary"),
            q.at("compiler"), q.at("node"), q.at("lock"));
#elif CI_EVIDENCE_GATE == 9
        result = evaluate(q.at("root").get<std::string>(), q.at("sha"),
            q.at("reports").get<std::string>(), q.at("hardening").get<std::string>());
#elif CI_EVIDENCE_GATE == 10
        result = ci_fault::evaluate(ci_tool::XmlDocument(q.at("xml")), q.at("sha"), q.at("image"));
#elif CI_EVIDENCE_GATE == 11
        if (q.value("action", "produce") == "constants")
            result = {{"pins", ci_client::pins}, {"capabilities", ci_client::capabilities},
                {"patches08", ci_client::patches08}, {"patches09", ci_client::patches09}};
        else if (q.value("action", "produce") == "collect") {
            if (q.contains("allowed")) {
                const auto names = q.at("allowed").get<std::set<std::string>>();
                result = ci_client::collect_tests(q.at("xml"), names);
            } else result = ci_client::collect_tests(q.at("xml"));
        } else if (q.value("action", "produce") == "hosted") {
            ci_client::require_hosted_runner(q.at("image"), q.at("environment"), q.at("version"));
            result = {{"hosted_runner_accepted", true}};
        } else result = ci_client::produce(q.at("image"), q.at("sha"), q.at("checked"),
            q.at("client"), q.at("states"));
#elif CI_EVIDENCE_GATE == 12
        result = ci_client::verify08(q.at("xml"), q.at("previous"), q.at("sha"), q.at("image"));
#elif CI_EVIDENCE_GATE == 13
        result = ci_client::verify09(q.at("xml"), q.at("previous"), q.at("sha"), q.at("image"));
#elif CI_EVIDENCE_GATE == 14
        if (q.value("action", "classify") == "hosted") {
            ci_fuzz_smoke::require_hosted_runner(q.at("image"), q.at("environment"),
                q.at("os_id"), q.at("version"), q.at("sha"), q.at("checked"));
            result = {{"allowed", true}};
        } else if (q.value("action", "classify") == "classify")
            result = {{"observed", ci_fuzz_smoke::classify(q.at("code"), q.at("log"),
                q.at("elapsed"), q.value("requested", ci_fuzz_smoke::runs))}};
        else if (q.value("action", "classify") == "bounded") {
            const auto measured = ci_fuzz_smoke::run_bounded(
                q.at("binary").get<std::string>(), q.at("corpus").get<std::string>());
            result = {{"observed", measured.observed}, {"elapsed", measured.elapsed}};
        } else if (q.value("action", "classify") == "report")
            result = ci_fuzz_smoke::report(q.at("sha"), q.at("image"), q.at("profile"),
                {q.at("observed"), q.at("elapsed")});
        else throw std::runtime_error("Unknown bounded fuzz fixture operation");
#elif CI_EVIDENCE_GATE == 15
        {
            const auto files = ci_auth_proposal::decode_stores(q.at("files"));
            const auto key = ci_auth_proposal::hex_decode(q.at("key"));
            const auto pair = q.at("pair_sha256").get<std::string>();
            const auto action = q.value("action", "propose");
            if (action == "propose")
                result = ci_auth_proposal::propose(files, key, q.at("generation"), pair,
                    q.value("previous_mac", std::string(64, '0')));
            else if (action == "inspect")
                result = ci_auth_proposal::inspect(q.at("candidate"), files, key,
                    q.at("checkpoint"), pair);
            else if (action == "successor")
                result = ci_auth_proposal::inspect_successor(q.at("candidate"), files, key,
                    q.at("checkpoint"), pair);
            else throw std::runtime_error("Unknown design arithmetic action");
        }
#elif CI_EVIDENCE_GATE == 16
        if (q.value("action", "evaluate") == "constants") {
            Json names = Json::array(), workflows_list = Json::array();
            for (const char* item : displays) names.push_back(item);
            for (const auto& [workflow, times] : workflows) {
                (void)times;
                workflows_list.push_back(workflow);
            }
            result = {{"displays", names}, {"workflows", workflows_list}};
        } else result = evaluate(q.at("root").get<std::string>(), q.at("sha"), q.at("image"));
#elif CI_EVIDENCE_GATE == 17
        {
            const auto action = q.value("action", "assess");
            if (action == "constants") {
                result = {{"services", services}, {"processes", hub_processes},
                    {"paths", stable_paths}, {"required_tools", required_tools}};
            } else if (action == "assess") result = assess(q.at("report"));
            else if (action == "path") result = path_metadata(q.at("path"));
            else if (action == "network") result = network_summary_from_interfaces(q.at("interfaces"));
            else if (action == "template") result = {{"valid", template_contract(q.at("root").get<std::string>())}};
            else throw std::runtime_error("Unknown Debian inventory fixture action");
        }
#elif CI_EVIDENCE_GATE == 18
        if (q.value("action", "validate") == "routes") result = routes;
        else {
            validate_response(q.at("path"), q.at("response"));
            result = {{"valid", true}};
        }
#elif CI_EVIDENCE_GATE == 19
        if (q.value("action", "compare") == "sha")
            result = {{"source_sha", required_source_sha(
                q.at("sha").is_string() ? q.at("sha").get<std::string>() : std::string())}};
        else result = compare(q.at("image"), q.at("runs"), q.at("reference"));
#elif CI_EVIDENCE_GATE == 20
        if (q.value("action", "listeners") == "port")
            result = listening_port(q.at("lines"), q.at("port"));
        else result = evaluate_listeners(q.at("lines"));
#endif
        std::cout << result.dump() << '\n';
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Synthetic evidence rejected: " << error.what() << '\n';
        return 1;
    }
}
