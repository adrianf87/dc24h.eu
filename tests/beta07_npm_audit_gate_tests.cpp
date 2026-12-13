#include "beta_qualification_fixtures.hpp"

using namespace beta_test;

int main() {
    return test_main([] {
        const auto example = npm_example();
        const auto evaluate = [](const Json& raw) { return npm_audit(raw, fixture_sha, fixture_sha, audit_image, 0); };
        const auto result = evaluate(example);
        require(result.at("advisory_totals").at("moderate") == 1 && result.at("raw_advisories_exported") == false &&
                result.dump().find("private-do-not-log") == std::string::npos, "Audit must export aggregate severity counts only");
        for (const auto* severity : {"high", "critical"}) {
            auto report = example;
            report["metadata"]["vulnerabilities"]["moderate"] = 0;
            report["metadata"]["vulnerabilities"][severity] = 1;
            report["vulnerabilities"]["synthetic-pkg"]["severity"] = severity;
            rejects([&] { (void)evaluate(report); }, "Unreviewed high-severity");
        }
        rejects([&] { (void)npm_audit(example, fixture_sha, other_sha, audit_image, 0); });
        rejects([&] { (void)npm_audit(example, fixture_sha, fixture_sha, fixture_image, 0); });
        rejects([&] { (void)npm_audit(example, fixture_sha, fixture_sha, audit_image, 1); });
        using Mutation = void (*)(Json&);
        for (const Mutation damage : {
                 +[](Json& r) { r["error"] = {{"code", "ENOAUDIT"}}; },
                 +[](Json& r) { r["metadata"]["vulnerabilities"]["total"] = 0; },
                 +[](Json& r) { r["vulnerabilities"].clear(); },
                 +[](Json& r) { r["vulnerabilities"]["synthetic-pkg"]["severity"] = "high"; },
                 +[](Json& r) { r["vulnerabilities"]["synthetic-pkg"]["severity"] = "unknown"; },
                 +[](Json& r) { r["auditReportVersion"] = 1; },
                 +[](Json& r) { r.erase("metadata"); }}) {
            auto report = example;
            damage(report);
            rejects([&] { (void)evaluate(report); });
        }
    });
}
