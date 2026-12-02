"""Exercise the shared service lifecycle with short-lived local child processes."""

import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import dc24h_service as service


def fixture(directory):
    service.AUTH_PID = directory / "auth.pid"
    service.bridge_ready = lambda: (directory / "bridge.ready").exists()
    service.webadmin_ready = lambda: (directory / "web.ready").exists()
    service.notify = (directory / "ready").write_text
    scripts = {
        "hub": "", "account-admin": "",
        "bridge": "time.sleep(0.25); Path('bridge.ready').touch()",
        "WebAdmin": "assert Path('bridge.ready').exists(); Path('web.ready').touch()",
    }
    programs = [service.Program(name, [sys.executable, "-c",
        f"import os, time; from pathlib import Path; Path({name + '.pid'!r}).write_text(str(os.getpid())); "
        f"{script + '; ' if script else ''}time.sleep(30)"], directory, {}) for name, script in scripts.items()]
    try:
        service.supervise(programs)
        return 0
    except RuntimeError as error:
        print(error, file=sys.stderr)
        return 1


class ServiceTests(unittest.TestCase):
    def test_readiness_and_shutdown_after_stop_or_child_failure(self):
        for child_fails in (False, True):
            with self.subTest(child_fails=child_fails), tempfile.TemporaryDirectory() as tmp:
                directory = Path(tmp)
                with subprocess.Popen([sys.executable, __file__, "--fixture", tmp], stderr=subprocess.PIPE) as parent:
                    try:
                        deadline = time.monotonic() + 5
                        while not (directory / "ready").exists() and parent.poll() is None:
                            self.assertLess(time.monotonic(), deadline)
                            time.sleep(0.025)
                        self.assertIsNone(parent.poll())
                        self.assertIn("READY=1", (directory / "ready").read_text())
                        pids = {path.stem: int(path.read_text()) for path in directory.glob("*.pid")}
                        self.assertEqual(pids["auth"], pids["account-admin"])
                        os.kill(pids["auth"] if child_fails else parent.pid, signal.SIGTERM)
                        _, errors = parent.communicate(timeout=5)
                        self.assertEqual(parent.returncode, int(child_fails), errors)
                        if child_fails:
                            self.assertIn(b"account-admin exited", errors)
                        self.assertFalse((directory / "auth.pid").exists())
                        self.assertTrue(all(not Path(f"/proc/{pid}").exists() for pid in pids.values()))
                    finally:
                        if parent.poll() is None:
                            parent.terminate()
                            parent.wait(timeout=5)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--fixture"]:
        sys.exit(fixture(Path(sys.argv[2])))
    unittest.main()
