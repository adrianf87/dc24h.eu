#!/usr/bin/env python3
"""Regression tests for strict bidirectional documentation filename parity."""

from pathlib import Path
import unittest

from project_checks import documentation_language_mismatches


class ProjectLanguagePolicyTests(unittest.TestCase):
    def test_former_us_only_runbooks_require_polish_counterparts(self):
        for name in (
            "PUBLIC_STAGE_II_DEBIAN13.md",
            "PUBLIC_STAGE_III_ADCS.md",
            "PUBLIC_STAGE_III_QUALIFICATION.md",
            "PUBLIC_STAGE_III_PREMERGE.md",
        ):
            with self.subTest(name=name):
                path = Path(name)
                self.assertEqual(documentation_language_mismatches({path}, set()), ([path], []))
                self.assertEqual(documentation_language_mismatches({path}, {path}), ([], []))

    def test_missing_files_in_both_languages(self):
        shared = Path("README.md")
        us_only = Path("US_GUIDE.md")
        pl_only = Path("PL_GUIDE.md")
        self.assertEqual(documentation_language_mismatches({shared, us_only}, {shared, pl_only}),
                         ([us_only], [pl_only]))

    def test_nested_paths_must_match_exactly(self):
        path = Path("nested") / "README.md"
        self.assertEqual(documentation_language_mismatches({path}, {Path("README.md")}),
                         ([path], [Path("README.md")]))

    def test_matching_localized_pairs_pass(self):
        common = {Path("README.md"), Path("nested/guide.md")}
        self.assertEqual(documentation_language_mismatches(common, common), ([], []))


if __name__ == "__main__":
    unittest.main()
