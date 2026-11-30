"""Compile-once adapter for native CI policy executables in synthetic tests.

Production checks live in C++; this helper only compiles them and passes
disposable input files. It never bypasses a runtime guard or runs against a
production host. CMake also provides these five executables as regular targets.
"""

import fcntl
import hashlib
import os
from pathlib import Path
import subprocess


NAMES = frozenset({"beta06_integrated_chaos_gate", "beta08_stage2_gate",
                   "beta09_stage3_gate", "stage3_premerge_gate",
                   "stage5_qualification_evidence"})


def executable(root, name):
    root = Path(root).resolve()
    if name not in NAMES:
        raise ValueError("Unknown native gate")
    source = root / "scripts" / (name + ".cpp")
    shared = root / "scripts/ci_tool_common.hpp"
    digest = hashlib.sha256(source.read_bytes() + shared.read_bytes()).hexdigest()[:16]
    folder = root / "build/native-fixture-gates"
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / (name + "-" + digest)
    with (folder / ".compile.lock").open("a+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not target.is_file():
            temporary = folder / (target.name + "-" + str(os.getpid()) + ".new")
            try:
                subprocess.run(["g++", "-std=c++20", "-O0", "-Wall", "-Wextra", "-Werror",
                                "-pedantic", str(source), "-o", str(temporary)],
                               cwd=root, capture_output=True, check=True, timeout=120)
                os.replace(temporary, target)
            finally:
                temporary.unlink(missing_ok=True)
    return target


def result(root, name, options, output):
    command = [str(executable(root, name)), *map(str, options), "--output", str(output)]
    completed = subprocess.run(command, capture_output=True, timeout=20, check=False)
    if completed.returncode != 0:
        raise ValueError(completed.stderr.decode("utf8", errors="replace")[:300])
    import json
    return json.loads(Path(output).read_text(encoding="utf8"))
