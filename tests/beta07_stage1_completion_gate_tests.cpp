#include "beta_qualification_fixtures.hpp"

using namespace beta_test;

int main() {
    return test_main([] {
        const auto result = stage1_completion(complete_stage1_manifest(), fixture_sha);
        require(result.at("accepted_patches") == 20 && result.at("successful_required_jobs") == 17 &&
                result.at("stage2_complete") == false && result.at("five_post_stage_fix_passes_complete") == false &&
                result.at("merge_authorized") == false && result.at("production_deployment_authorized") == false,
                "Synthetic Stage 1 evidence must never approve merge or deployment");
        using Mutation = void (*)(Json&);
        for (const Mutation damage : {
                 +[](Json& m) { m["jobs"][0]["conclusion"] = "skipped"; },
                 +[](Json& m) { m["jobs"][0]["status"] = "queued"; },
                 +[](Json& m) { m["jobs"][0]["head_sha"] = other_sha; },
                 +[](Json& m) { m["jobs"].erase(0); },
                 +[](Json& m) { m["patches"]["0.7.19"] = false; },
                 +[](Json& m) { m["artifacts"]["real_passkey"] = false; },
                 +[](Json& m) { m["version"] = "beta-0.6.16"; },
                 +[](Json& m) { auto first = m["jobs"].at(0); m["jobs"].back() = first; }}) {
            auto manifest = complete_stage1_manifest();
            damage(manifest);
            rejects([&] { (void)stage1_completion(manifest, fixture_sha); });
        }
    });
}
