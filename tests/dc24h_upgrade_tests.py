#!/usr/bin/env python3
"""Unit regressions for upgrade safety gates; no root or MariaDB required."""
import importlib.util
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("dc24h_upgrade", ROOT / "scripts/dc24h_upgrade.py")
upgrade = importlib.util.module_from_spec(spec)
spec.loader.exec_module(upgrade)


class UpgradeTests(unittest.TestCase):
    def entry(self, path, secret=False, component="hub"):
        return {"installed_path": path, "is_secret": secret, "component": component}

    def test_retirement_only_prior_managed_nonsecret_code(self):
        old = [self.entry("/opt/dc24h/bin/old"), self.entry("/opt/dc24h/bin/keep"),
               self.entry("/opt/dc24h/bin/secret", True), self.entry("/etc/passwd"),
               self.entry("/opt/dc24h/bin/../config/key"),
               self.entry("/opt/dc24h/bin-other/old"),
               self.entry("/opt/dc24h/bin/config", component="config")]
        new = {"/opt/dc24h/bin/keep", "/opt/dc24h/bin/new"}
        plan = upgrade.plan_files(old, new)
        self.assertEqual(plan["retire"], ["/opt/dc24h/bin/old"])
        self.assertEqual(plan["new"], ["/opt/dc24h/bin/new"])
        self.assertEqual(len(plan["preserve"]), 5)

    def test_duplicate_inventory_refused(self):
        row = self.entry("/opt/dc24h/bin/old")
        with self.assertRaises(upgrade.UpgradeError):
            upgrade.plan_files([row, row], set())

    def test_sql_identifiers(self):
        self.assertEqual(upgrade.identifier("dc24h_db"), chr(96) + "dc24h_db" + chr(96))
        for value in ("mysql;DROP", "a.b", "", "a" * 65):
            with self.assertRaises(upgrade.UpgradeError):
                upgrade.identifier(value)

    def test_schema_normalization_only_auto_increment(self):
        with tempfile.TemporaryDirectory() as tmp:
            a, b = Path(tmp) / "a", Path(tmp) / "b"
            a.write_bytes(b"CREATE TABLE t (x INT) ENGINE=InnoDB AUTO_INCREMENT=2")
            b.write_bytes(b"CREATE TABLE t (x INT) ENGINE=InnoDB AUTO_INCREMENT=9")
            self.assertEqual(upgrade.normalized_schema(a), upgrade.normalized_schema(b))
            b.write_bytes(b"CREATE TABLE t (x BIGINT) ENGINE=InnoDB AUTO_INCREMENT=9")
            self.assertNotEqual(upgrade.normalized_schema(a), upgrade.normalized_schema(b))

    def test_refuse_noninnodb_and_views(self):
        for row in [{"name": "a", "type": "VIEW", "engine": None},
                    {"name": "a", "type": "BASE TABLE", "engine": "MyISAM"}]:
            with self.assertRaises(upgrade.UpgradeError):
                upgrade.check_tables([row])

    def test_symlink_parent_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "actual").mkdir()
            (root / "actual/file").write_text("data")
            (root / "link").symlink_to(root / "actual", target_is_directory=True)
            with self.assertRaises(upgrade.UpgradeError):
                upgrade.canonical_path(str(root / "link/file"))

    def test_journal_preserves_previous_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upgrade.journal(root, "backed-up", original_sha256="hash")
            upgrade.journal(root, "qualified", prepared_sha256="other")
            import json
            data = json.loads((root / "upgrade.json").read_text())
            self.assertEqual(data["original_sha256"], "hash")
            self.assertEqual(data["phase"], "qualified")

    def test_rebuild_refuses_failed_restore_before_drop(self):
        from unittest.mock import Mock
        prod, scratch = Mock(), Mock()
        scratch.restore.side_effect = upgrade.UpgradeError("restore failed")
        with patch.object(upgrade, "assert_scratch"):
            with self.assertRaises(upgrade.UpgradeError):
                upgrade.rebuild_database(prod, scratch, "dc24h", Path("/unused"), Mock(),
                                         Path("/unused/original.sql"), "hash")
        scratch.drop.assert_not_called()
        prod.drop.assert_not_called()


if __name__ == "__main__":
    unittest.main()
