#include "beta07_ci_deb.hpp"
#include "process_test_command.hpp"
#include "../scripts/twilight_evidence.hpp"

namespace {
using namespace beta_test;
using dc24h::twilight::migration_gate;
using dc24h::twilight::proofs;
using dc24h::twilight::previous_sha;
const std::string sha(40, 'b');
constexpr auto image = "ubuntu-24.04";

Json valid_record() {
    Json record = {{"schema", 1}, {"source_sha", sha}, {"previous_sha", previous_sha}, {"os_image", image},
        {"legacy_package", deb::legacy_package}, {"twilight_package", deb::package},
        {"legacy_hub_sha256", std::string(64, 'c')}, {"twilight_hub_sha256", std::string(64, 'd')},
        {"production_deployment_or_migration_claim", false}};
    for (const auto* name : proofs) {
        record[name] = true;
    }
    return record;
}
} // namespace

int main(int argc, char** argv) {
    return test_main([&] {
        require(argc == 2, "Expected the Stage IV gate executable");
        const auto record = valid_record();
        const auto result = migration_gate(record, sha, image);
        require(result.at("actual_old_new_old_package_and_unit_rehearsal_verified") == true &&
                result.at("production_upgrade_or_migration_authorized") == false &&
                result.at("github_hosted_ci_only") == true, "Wrong scope in Stage IV migration result");
        for (const auto* name : proofs) {
            auto invalid = record;
            invalid.erase(name);
            rejects([&] { migration_gate(invalid, sha, image); }, name);
            invalid[name] = false;
            rejects([&] { migration_gate(invalid, sha, image); }, name);
        }
        const Json changes{{"source_sha", std::string(40, 'a')},
                 {"previous_sha", std::string(40, 'f')}, {"os_image", "ubuntu-20.04"},
                 {"legacy_package", "dc24h"}, {"twilight_package", "dc24h-twilight"},
                 {"production_deployment_or_migration_claim", true}, {"legacy_hub_sha256", "bad"},
                 {"twilight_hub_sha256", std::string(64, 'c')}};
        for (const auto& [field, value] : changes.items()) {
            auto invalid = record;
            invalid[field] = value;
            rejects([&] { migration_gate(invalid, sha, image); });
        }
        rejects([&] { migration_gate(record, "bad", image); }, "Exact source");
        rejects([&] { migration_gate(record, sha, "ubuntu-20.04"); }, "Exact source");

        const TestDirectory directory("dc24h-migration-gate");
        const auto input = directory.path / "input.json";
        const auto output = directory.path / "result.json";
        write_private_file(input, record.dump());
        const Arguments args{argv[1], "--report", input.string(), "--sha", sha, "--os-image", image, "--output", output.string()};
        const auto run = capture(args, 10s, directory.path);
        require(run.status == 0, run.err);
        require(Json::parse(read_file(output)) == result, "Wrong report from the standalone CLI");
        require(capture(args).status != 0, "CLI overwrote existing report");
    });
}
