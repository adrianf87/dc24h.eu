"""Native C++20 evaluation of synthetic CI inputs; no Python policy logic."""

import fcntl
import hashlib
import json
import os
from pathlib import Path
import subprocess


GATES = {
    "npm": 1, "fuzz": 2, "buildchain": 3, "security": 4,
    "release07": 5, "release09": 6, "completion07": 7,
    "transport08": 8, "release08": 9, "bounded_fault": 10,
    "client07": 11, "stage08": 12, "stage09": 13, "fuzzsmoke": 14,
    "proposal": 15, "stage6": 16, "public2": 17, "pilot": 18,
    "endurance": 19, "vps": 20,
}


def evaluate(root, name, payload):
    root = Path(root).resolve()
    number = GATES[name]
    prebuilt = os.environ.get("DC24H_NATIVE_EVIDENCE_DIR")
    if prebuilt:
        target = Path(prebuilt) / f"native_evidence_gate_{number}"
        if not target.is_file() or not os.access(target, os.X_OK):
            raise RuntimeError(f"Missing prebuilt native fixture evaluator: {name} ({number})")
    else:
        # Local standalone tests may still compile on demand. CTest and hosted
        # fuzz jobs always supply the prebuilt path to avoid runtime contention.
        target = _compile_standalone(root, name, number)
    completed = subprocess.run([str(target)], input=json.dumps(payload).encode(),
                               capture_output=True, timeout=20)
    if completed.returncode:
        raise ValueError(completed.stderr.decode("utf8", errors="replace")[:300])
    return json.loads(completed.stdout)


def _compile_standalone(root, name, number):
    wrapper = root / "tests/native_evidence_evaluate.cpp"
    source = next((root / "scripts").glob({
        "npm": "beta07_npm_audit_gate.cpp", "fuzz": "beta09_fuzz_envelope.cpp",
        "buildchain": "beta08_build_chain_audit.cpp", "security": "beta09_security_envelope.cpp",
        "release07": "beta07_release_candidate_gate.cpp", "release09": "beta09_release_candidate_gate.cpp",
        "completion07": "beta07_stage1_completion_gate.cpp", "transport08": "beta08_transport_evidence.cpp",
        "release08": "beta08_release_candidate_gate.cpp", "bounded_fault": "beta07_bounded_fault_gate.cpp",
        "client07": "beta07_client_evidence.cpp", "stage08": "beta08_stage1_gate.cpp",
        "stage09": "beta09_stage1_gate.cpp", "fuzzsmoke": "beta08_fuzz_smoke.cpp",
        "proposal": "beta09_stage2_auth_proposal.cpp", "stage6": "dc24h_stage6_preflight.cpp",
        "public2": "public_stage2_preflight.cpp", "pilot": "remote_pilot_check.cpp",
        "endurance": "stage4_endurance_gate.cpp", "vps": "stage4_vps_preflight.cpp",
    }[name]))
    headers = sorted((root / "scripts").glob("ci_*policy.hpp"))
    digest = hashlib.sha256(b"".join(p.read_bytes() for p in [wrapper, source, *headers])).hexdigest()[:16]
    build = root / "build/native-fixture-gates"
    build.mkdir(parents=True, exist_ok=True)
    target = build / f"{name}-{digest}"
    with (build / ".compile.lock").open("a+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not target.is_file():
            temp = build / f"{target.name}-{os.getpid()}.new"
            try:
                compile_result = subprocess.run(
                    ["g++", "-std=c++20", "-O0", "-Wall", "-Wextra", "-Werror",
                     "-pedantic", f"-DCI_EVIDENCE_GATE={number}",
                     str(wrapper), *(["-lssl"] if name == "pilot" else []),
                     "-lcrypto", "-o", str(temp)],
                    cwd=root, capture_output=True, timeout=120)
                if compile_result.returncode:
                    details = compile_result.stderr.decode("utf8", errors="replace")[-2000:]
                    raise RuntimeError(
                        f"Native fixture {name} compilation failed "
                        f"(exit {compile_result.returncode}): {details}")
                os.replace(temp, target)
            finally:
                temp.unlink(missing_ok=True)
    return target
