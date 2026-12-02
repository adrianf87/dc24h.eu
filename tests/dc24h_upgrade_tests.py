#!/usr/bin/env python3
"""Unit regressions for upgrade safety gates; no root or MariaDB required."""
import importlib.util
import sys
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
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

    def test_split_units_are_retired_before_the_new_unit_is_published(self):
        from unittest.mock import Mock
        old = [self.entry(path, component="systemd") for path in upgrade.UNITS[1:]]
        self.assertEqual(upgrade.plan_files(old, {upgrade.UNITS[0]})["retire"],
                         sorted(upgrade.UNITS[1:]))
        with tempfile.TemporaryDirectory() as tmp:
            paths = tuple(Path(tmp) / Path(path).name for path in upgrade.UNITS)
            for path in paths[1:]:
                path.touch()
            indexed = {str(path): self.entry(str(path), component="systemd") for path in paths[1:]}
            runner = Mock()
            with patch.object(upgrade, "UNITS", tuple(map(str, paths))), \
                    patch.object(upgrade, "verify_managed_file", side_effect=lambda entry: Path(entry["installed_path"])):
                with self.assertRaises(upgrade.UpgradeError):
                    upgrade.remove_managed_units(runner, {str(paths[1]): indexed[str(paths[1])]}, (paths[0].name,))
                runner.run.assert_not_called()
                self.assertTrue(all(path.is_file() for path in paths[1:]))
                runner.run.side_effect = lambda *_: self.assertTrue(all(path.is_file() for path in paths[1:]))
                upgrade.remove_managed_units(runner, indexed, (paths[0].name,))
            runner.run.assert_called_once_with("systemctl", "disable", *(path.name for path in paths[1:]))
            self.assertTrue(all(not path.exists() for path in paths))

    def test_sql_identifiers(self):
        self.assertEqual(upgrade.identifier("dc24h_db"), chr(96) + "dc24h_db" + chr(96))
        for value in ("mysql;DROP", "a.b", "", "a" * 65):
            with self.assertRaises(upgrade.UpgradeError):
                upgrade.identifier(value)

    def test_schema_normalization_only_auto_increment(self):
        with tempfile.TemporaryDirectory() as tmp:
            a, b = Path(tmp) / "a", Path(tmp) / "b"
            a.write_bytes(b"CREATE TABLE t (x INT\n) ENGINE=InnoDB AUTO_INCREMENT=2")
            b.write_bytes(b"CREATE TABLE t (x INT\n) ENGINE=InnoDB AUTO_INCREMENT=9")
            self.assertEqual(upgrade.normalized_schema(a), upgrade.normalized_schema(b))
            b.write_bytes(b"CREATE TABLE t (x BIGINT\n) ENGINE=InnoDB AUTO_INCREMENT=9")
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

    def test_publish_path_rejects_missing_leaf_below_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "actual").mkdir()
            (root / "link").symlink_to(root / "actual", target_is_directory=True)
            with self.assertRaises(upgrade.UpgradeError):
                upgrade.check_publish_path(str(root / "link/new"))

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


    def test_scratch_must_not_share_datadir(self):
        from unittest.mock import Mock
        with tempfile.TemporaryDirectory() as tmp:
            prod, scratch = Mock(), Mock()
            info = {"datadir": tmp, "version": "11", "network": 1, "binlog": 0, "events": "OFF"}
            prod.info.return_value = scratch.info.return_value = info
            with self.assertRaises(upgrade.UpgradeError):
                upgrade.assert_scratch(prod, scratch, "dc24h", empty=True)

    def test_rebuild_order_and_all_data_checks(self):
        from unittest.mock import Mock
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            prod, scratch = Mock(), Mock()
            events = []
            prod.dump.side_effect = lambda *a: events.append("source-data") or "original"
            scratch.restore.side_effect = lambda *a: events.append("restore:" + Path(a[0]).name)
            scratch.drop.side_effect = lambda *a: events.append("drop-scratch")
            scratch.create.side_effect = lambda *a: events.append("create-clean")
            scratch.sql.side_effect = lambda *a: events.append("sql") or ["0"]
            scratch.rows.return_value = []
            scratch.tables.return_value = [{"name": "accounts", "type": "BASE TABLE",
                                            "engine": "InnoDB", "next": None}]

            def dump(name, path, kind="full"):
                events.append("dump:" + Path(path).name)
                if kind == "schema":
                    Path(path).write_bytes(b"CREATE TABLE accounts (id INT)")
                return {"restored-data.sql": "original", "migrated-data.sql": "migrated",
                        "clean-data.sql": "migrated", "prepared.sql": "prepared"}.get(Path(path).name, "schema")

            scratch.dump.side_effect = dump
            with patch.object(upgrade, "assert_scratch"):
                result = upgrade.rebuild_database(prod, scratch, "dc24h", folder,
                    lambda: events.append("migrate"), folder / "original.sql", "backup")
            self.assertEqual(result, (folder / "prepared.sql", "prepared", "migrated"))
            self.assertLess(events.index("restore:original.sql"), events.index("drop-scratch"))
            self.assertLess(events.index("dump:migrated-data.sql"), events.index("drop-scratch"))
            self.assertLess(events.index("create-clean"), events.index("restore:migrated-data.sql"))
            self.assertLess(events.index("dump:clean-data.sql"), events.index("dump:prepared.sql"))
            self.assertEqual(events.count("migrate"), 2)
            prod.drop.assert_not_called()

    def test_rebuild_stops_on_different_restored_data(self):
        from unittest.mock import Mock
        prod, scratch = Mock(), Mock()
        prod.dump.return_value = "expected"
        scratch.dump.return_value = "different"
        migrate = Mock()
        with patch.object(upgrade, "assert_scratch"):
            with self.assertRaises(upgrade.UpgradeError):
                upgrade.rebuild_database(prod, scratch, "dc24h", Path("/unused"), migrate,
                                         Path("/unused/original.sql"), "hash")
        migrate.assert_not_called()
        scratch.drop.assert_not_called()
        prod.drop.assert_not_called()


if __name__ == "__main__":
    unittest.main()
