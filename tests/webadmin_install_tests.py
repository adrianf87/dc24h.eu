"""Verify publication, asset retention and interrupted installation in a private prefix."""

import errno
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location(
    "install_webadmin", Path(__file__).resolve().parents[1] / "cmake/install-webadmin.py"
)
installer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(installer)


class PublicationTests(unittest.TestCase):
    def setUp(self):
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        self.root = Path(private.name)
        self.destination = self.root / "install/share/dc24h/webadmin"

    def build(self, number, shared_name=None):
        tree = self.root / f"build-{number}"
        (tree / "assets").mkdir(parents=True)
        inputs = {name: str(number) for name in installer.ENTRY_FILES}
        inputs.update({f"assets/{shared_name or number}.js": f"bundle {number}",
                       f"assets/{number}.css": f"style {number}"})
        for name, body in inputs.items():
            (tree / name).write_text(body)
        manifest = {"schema": 1, "clean": True, "version": str(number), "commit": f"{number:040x}",
                    "files": {name: hashlib.sha256(body.encode()).hexdigest() for name, body in inputs.items()}}
        (tree / installer.MANIFEST).write_text(json.dumps(manifest))
        return tree, installer.verify_tree(tree)

    def publish(self, build):
        installer.publish(*build, self.destination)

    def backups(self):
        return installer.inspect_backups(self.destination.parent)[1]

    def assert_active(self, number, retained=()):
        self.assertEqual(installer.verify_tree(self.destination, installed=True)["version"], str(number))
        self.assertEqual({item.stem for item in (self.destination / "assets").iterdir()},
                         {str(item) for item in (number, *retained)})

    def test_retention_reinstall_and_strict_source_inventory(self):
        builds = [self.build(i) for i in range(1, 6)]
        for build in builds:
            self.publish(build)
        self.assert_active(5, (3, 4))
        backups = self.backups()
        self.assertEqual({release["version"] for _, release in backups}, {"3", "4"})
        self.publish(builds[-1])
        self.assertEqual(self.backups(), backups)
        with self.assertRaisesRegex(ValueError, "does not match the files"):
            installer.verify_tree(self.destination)

    def test_retention_ignores_equal_directory_timestamps_and_clock_reversal(self):
        # A guest filesystem can return identical mtimes for rapid
        # publications. Force ties and a backwards wall clock deliberately.
        timestamp = 1_700_000_000_000_000_000
        for number in range(1, 6):
            with patch.object(installer.time, "time_ns", return_value=timestamp - number):
                self.publish(self.build(number))
            for work, _ in self.backups():
                os.utime(work, ns=(timestamp, timestamp))
        self.assert_active(5, (3, 4))
        self.assertEqual([release["version"] for _, release in self.backups()], ["4", "3"])
        orders = [installer.backup_order(work, work.lstat()) for work, _ in self.backups()]
        self.assertGreater(orders[0], orders[1])

    def test_reused_asset_name_aborts_before_swap(self):
        self.publish(self.build(1, "shared"))
        with self.assertRaisesRegex(ValueError, "reused for different content"):
            self.publish(self.build(2, "shared"))
        self.assertEqual(installer.verify_tree(self.destination)["version"], "1")
        self.assertEqual(self.backups(), [])

    def test_sync_errors_before_and_after_atomic_exchange(self):
        self.publish(self.build(1))
        next_build = self.build(2)
        with patch.object(installer.os, "fsync", side_effect=OSError(errno.EIO, "file sync failed")):
            with self.assertRaises(OSError):
                self.publish(next_build)
        self.assert_active(1)
        self.assertEqual(self.backups(), [])

        sync_directory = installer.sync_directory

        def fail_after_exchange(path):
            if path == self.destination.parent and (self.destination / "assets/2.js").exists():
                raise OSError(errno.EIO, "parent sync failed")
            sync_directory(path)

        with patch.object(installer, "sync_directory", side_effect=fail_after_exchange):
            with self.assertRaises(OSError):
                self.publish(next_build)
        self.assert_active(2, (1,))
        self.assertEqual(self.backups()[0][1]["version"], "1")
        self.publish(next_build)
        self.assert_active(2, (1,))
        self.assertEqual(len(self.backups()), 1)

    def test_crash_leaves_only_complete_published_trees(self):
        self.publish(self.build(1))
        next_build = self.build(2)
        for exchanged in (False, True):
            with self.subTest(exchanged=exchanged):
                sync_directory = installer.sync_directory

                def stop_at_parent_sync(path):
                    if path == self.destination.parent and exchanged == (self.destination / "assets/2.js").exists():
                        os._exit(79)
                    sync_directory(path)

                child = os.fork()
                if child == 0:
                    with patch.object(installer, "sync_directory", side_effect=stop_at_parent_sync):
                        self.publish(next_build)
                    os._exit(1)
                _, status = os.waitpid(child, 0)
                self.assertTrue(os.WIFEXITED(status))
                self.assertEqual(os.WEXITSTATUS(status), 79)
                if exchanged:
                    self.assert_active(2, (1,))
                else:
                    self.assert_active(1)
        self.publish(next_build)
        self.assert_active(2, (1,))
        self.assertEqual(installer.inspect_backups(self.destination.parent)[0], [])
        self.assertEqual(self.backups()[0][1]["version"], "1")


if __name__ == "__main__":
    unittest.main()
