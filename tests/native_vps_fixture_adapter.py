"""Test-only listener assertion bridge to native VPS inventory C++."""
from pathlib import Path
from native_evidence_bridge import evaluate

ROOT = Path(__file__).resolve().parents[1]


def evaluate_listeners(lines):
    return evaluate(ROOT, "vps", {"action": "listeners", "lines": lines})


def listening_port(lines, port):
    return evaluate(ROOT, "vps", {"action": "port", "lines": lines, "port": port})
