import subprocess
import sys
import tempfile
from pathlib import Path


binary = sys.argv[1]
dependencies = subprocess.check_output(["ldd", binary], text=True)
assert "libmariadb" not in dependencies, dependencies

with tempfile.TemporaryDirectory(prefix="dc24h-no-db-") as directory:
    config = Path(directory) / "hub.ini"
    config.write_text("[network]\nlisten=127.0.0.1:0\n")
    hub = subprocess.Popen([binary, "--config", str(config)], stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, text=True)
    try:
        for line in hub.stderr:
            if "Network listening on" in line:
                break
        else:
            raise AssertionError("Database-free hub failed to start")
        hub.terminate()
        assert hub.wait(timeout=5) == 0
    finally:
        if hub.poll() is None:
            hub.kill()
            hub.wait(timeout=5)

    with config.open("a") as file:
        file.write("[database]\nenabled=on\npassword_file=missing\n")
    result = subprocess.run([binary, "--config", str(config), "--check-database"],
                            capture_output=True, text=True, timeout=5)
    assert result.returncode == 1, result
    assert "Database support is disabled in this build" in result.stderr, result.stderr
