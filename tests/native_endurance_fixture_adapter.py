"""Test-only bridge from Python integration fixtures to native endurance policy."""
from pathlib import Path

from native_evidence_bridge import evaluate

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = ROOT / "tests/fixtures/stage1_ubuntu_loopback_reference.json"
WINDOWS = 3
REQUESTS_PER_WINDOW = 32


def required_source_sha(sha):
    return evaluate(ROOT, "endurance", {"action": "sha", "sha": sha})["source_sha"]


def compare(os_image, runs, reference=None):
    import json
    baseline = json.loads(REFERENCE.read_text()) if reference is None else reference
    return evaluate(ROOT, "endurance", {"image": os_image,
                                         "runs": runs, "reference": baseline})
