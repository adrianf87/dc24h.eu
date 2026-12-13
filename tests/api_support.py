"""Compatibility imports for process suites that still use the Python runner."""
import json
import os
from pathlib import Path
import subprocess
import sys


def _client(*arguments, input_text=None):
    executable = os.environ.get("DC24H_API_TEST_CLIENT")
    if executable is None:
        executable = Path(sys.argv[1]).resolve().with_name("api_test_client")
    result = subprocess.run([executable, *arguments], input=input_text,
                            capture_output=True, text=True, timeout=8)
    if result.returncode == 2:
        raise OSError(result.stderr.strip())
    if result.returncode != 0:
        raise AssertionError(result.stderr.strip())
    return result.stdout


def enable_api(ini, directory):
    return Path(directory) / "admin.sock", _client("enable", ini, directory).strip()


def fetch_status(endpoint, token, target="/api/v1/status"):
    return json.loads(_client("get", endpoint, target, input_text=token + "\n"))
