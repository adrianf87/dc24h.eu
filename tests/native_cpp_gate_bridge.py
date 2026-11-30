"""Compile-once adapter for native CI policy executables in synthetic tests.

Production checks live in C++; this helper only compiles them and passes
disposable input files. It never runs against a production host. CMake also
provides these executables as regular targets. Synthetic SHA bypass is only
compiled into the separately built build-chain test fixture.
"""

import fcntl
import hashlib
import os
from pathlib import Path
import subprocess


NAMES = frozenset({"beta06_integrated_chaos_gate", "beta08_stage2_gate",
                   "beta09_stage3_gate", "stage3_premerge_gate",
                   "stage5_qualification_evidence", "beta08_build_chain_audit",
                   "remote_pilot_check"})


def executable(root, name):
    root = Path(root).resolve()
    if name not in NAMES:
        raise ValueError("Unknown native gate")
    source = root / "scripts" / (name + ".cpp")
    shared = root / "scripts/ci_tool_common.hpp"
    extra = b""
    if name in ("beta08_build_chain_audit", "remote_pilot_check"):
        extra = b"".join(p.read_bytes() for p in sorted((root / "scripts").glob("ci_*policy.hpp")))
    digest = hashlib.sha256(source.read_bytes() + shared.read_bytes() + extra).hexdigest()[:16]
    folder = root / "build/native-fixture-gates"
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / (name + "-" + digest)
    with (folder / ".compile.lock").open("a+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not target.is_file():
            temporary = folder / (target.name + "-" + str(os.getpid()) + ".new")
            try:
                extra_flags = (["-DCI_EVIDENCE_TEST_FIXTURE"] if name == "beta08_build_chain_audit" else [])
                extra_link = (["-lssl", "-lcrypto"] if name == "remote_pilot_check"
                              else ["-lcrypto"] if name == "beta08_build_chain_audit" else [])
                subprocess.run(["g++", "-std=c++20", "-O0", "-Wall", "-Wextra", "-Werror",
                                "-pedantic", *extra_flags, str(source), *extra_link, "-o", str(temporary)],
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
