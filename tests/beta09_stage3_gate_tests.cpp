#include "beta09_stage_evidence.hpp"
#include "beta_qualification_fixtures.hpp"

using namespace beta_test;

int main() {
    return test_main([] {
        const TestDirectory root("beta09-stage3");
        const auto dpkg = root.path / "dpkg.json";
        const auto node = root.path / "node.json";
        const Json identity{{"schema", 1}, {"source_sha", fixture_sha}, {"os_image", fixture_image}};
        auto dpkg_record = identity;
        auto node_record = identity;
        for (const auto* flag : dpkg_proofs) {
            dpkg_record[flag] = true;
        }
        for (const auto* flag : node_proofs) {
            node_record[flag] = true;
        }
        dpkg_record["production_package_or_rollback_claim"] = false;
        node_record["production_service_changed"] = false;
        const auto write = [](const fs::path& path, const Json& report) { write_private_file(path, report.dump()); };
        write(dpkg, dpkg_record);
        write(node, node_record);
        const auto evaluate = [&] { return beta09_stage3(dpkg, node, fixture_sha, fixture_image); };
        const auto result = evaluate();
        require(result.at("beta_0_9_12_actual_systemd_cpp_and_node_ci_verified") == true &&
                result.at("production_deployment_or_rollback_proven") == false);
        rejects([&] { beta09_stage3(dpkg, node, std::string(39, 'b'), fixture_image); }, "exact SHA");
        rejects([&] { beta09_stage3(dpkg, node, other_sha, fixture_image); }, "bound to");
        for (const auto* proof : {"historical_maintenance_actual_password_totp_and_browser_passkey",
                                  "historical_maintenance_pinned_status_adapter_ci_only"}) {
            auto changed = dpkg_record;
            changed[proof] = false;
            write(dpkg, changed);
            rejects(evaluate, "required executed proof");
        }
        write(dpkg, dpkg_record);
        node_record["loopback_only_listener"] = false;
        write(node, node_record);
        rejects(evaluate, "required executed proof");
    });
}
