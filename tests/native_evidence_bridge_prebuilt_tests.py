"""Ensure hosted CTest fixtures use already compiled C++ policy evaluators."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from native_evidence_bridge import evaluate  # noqa: E402


ROOT = Path(__file__).resolve().parent.parent


class NativeEvidenceBridgePrebuiltTests(unittest.TestCase):
    def test_prebuilt_uses_single_process_without_compiler(self):
        with tempfile.TemporaryDirectory(prefix="dc24h-native-prebuilt-") as folder:
            target = Path(folder) / "native_evidence_gate_9"
            target.symlink_to("/bin/true")
            response = subprocess.CompletedProcess([str(target)], 0, b'{"ok": true}', b"")
            with mock.patch.dict(os.environ, {"DC24H_NATIVE_EVIDENCE_DIR": folder}), \
                 mock.patch("native_evidence_bridge.subprocess.run", return_value=response) as run:
                self.assertEqual(evaluate(ROOT, "release08", {"sha": "a" * 40}), {"ok": True})
            run.assert_called_once()
            self.assertEqual(run.call_args.args[0], [str(target)])

    def test_missing_prebuilt_refuses_without_compiler(self):
        with tempfile.TemporaryDirectory(prefix="dc24h-native-prebuilt-") as folder:
            with mock.patch.dict(os.environ, {"DC24H_NATIVE_EVIDENCE_DIR": folder}), \
                 mock.patch("native_evidence_bridge.subprocess.run") as run:
                with self.assertRaisesRegex(RuntimeError, "Missing prebuilt native fixture evaluator"):
                    evaluate(ROOT, "release08", {})
                run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
