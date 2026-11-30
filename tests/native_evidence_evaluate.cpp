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
#endif
        std::cout << result.dump() << '\n';
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Synthetic evidence rejected: " << error.what() << '\n';
        return 1;
    }
}
