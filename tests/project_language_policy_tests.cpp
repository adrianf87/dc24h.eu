#include "beta_test_support.hpp"
#include "project_checks.hpp"

namespace {
using namespace project_checks;
using beta_test::fs::path;
using beta_test::require;

void language_policy() {
    for (const path name : {"PUBLIC_STAGE_II_DEBIAN13.md", "PUBLIC_STAGE_III_ADCS.md",
                            "PUBLIC_STAGE_III_QUALIFICATION.md", "PUBLIC_STAGE_III_PREMERGE.md"}) {
        require(documentation_language_mismatches({name}, {}) == std::pair{MissingPaths{name}, MissingPaths{}},
                "Missing PL counterpart was accepted");
        require(documentation_language_mismatches({name}, {name}) == std::pair{MissingPaths{}, MissingPaths{}},
                "Matching counterpart was refused");
    }
    require(documentation_language_mismatches({"README.md", "US_GUIDE.md"}, {"README.md", "PL_GUIDE.md"}) ==
            std::pair{MissingPaths{"US_GUIDE.md"}, MissingPaths{"PL_GUIDE.md"}}, "Expected both missing filenames");
    require(documentation_language_mismatches({"nested/README.md"}, {"README.md"}) ==
            std::pair{MissingPaths{"nested/README.md"}, MissingPaths{"README.md"}}, "Different paths matched");
    const Paths common{"README.md", "nested/guide.md"};
    require(documentation_language_mismatches(common, common) == std::pair{MissingPaths{}, MissingPaths{}},
            "Matching documentation trees were refused");
}
} // namespace

int main() {
    return beta_test::test_main(language_policy);
}
