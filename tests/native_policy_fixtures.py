"""Fixture builders shared by native C++ assertions and remaining Python tests.

This module intentionally defines zero Python unittest cases.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

SHA = "a" * 40
OS = "ubuntu-24.04"


def artificial_complete_manifest():
    images = ("ubuntu-22.04", "ubuntu-24.04", "ubuntu-26.04")
    required = {(kind, image, configuration) for image in images for kind, configuration in (
        ("cpp", "Debug"), ("cpp", "Release"), ("webadmin", "browser"),
        ("vm", "integrated"), ("codeql", "cpp-typescript"))}
    required.update({("sanitizer", "ubuntu-24.04", "address"),
                     ("sanitizer", "ubuntu-24.04", "undefined")})
    return {"schema": 1, "head_sha": SHA, "version": "beta-0.7.20",
            "patches": {f"0.7.{n}": True for n in range(1, 21)},
            "jobs": [{"kind": kind, "os_image": image, "configuration": configuration,
                      "head_sha": SHA, "status": "completed", "conclusion": "success", "run_id": 1}
                     for kind, image, configuration in sorted(required)],
            "artifacts": {name: True for name in (
                "ncdc_matrix", "real_passkey", "matched_six_store", "installed_dpkg_rollback",
                "three_transport_windows", "bounded_exhaustion", "npm_advisories",
                "action_lock_provenance", "risk_register", "pl_runbook")}}


def data():
    adc = {"schema": 1, "source_sha": SHA, "os_image": OS, "windows": {}}
    for profile in ("adc", "adcs"):
        adc["windows"][profile] = [{
            "schema": 1, "profile": profile, "target": "127.0.0.1 only",
            "requests": 32, "success": 32, "failure": 0, "capacity_claim": False,
            "concurrency": 4, "configured_rate_per_second": 8,
            "p50_ms": 4.0, "p95_ms": 10.0, "p99_ms": 12.0,
            "latency_samples_ms": [4.0] * 16 + [10.0] * 15 + [12.0],
            "elapsed_seconds": 4.0, "successful_requests_per_second": 8.0,
            "target_rss_before_kib": 1000, "target_rss_after_kib": 1050,
            "target_cpu_mean_percent_one_core": 15.0, "error_kinds": {},
        } for _ in range(3)]
    https = {"schema": 1, "source_sha": SHA, "os_image": OS,
             "beta07_three_windows": []}
    for i in range(3):
        https["beta07_three_windows"].append({
            "schema": 1, "window": i + 1, "requests": 8, "success": 8, "failure": 0,
            "concurrency": 2, "rate_limit_safe_batch_spacing_ms": 2200,
            "p50_ms": 20.0, "p95_ms": 40.0, "p99_ms": 40.0,
            "latency_samples_ms": [20.0] * 4 + [30.0] * 3 + [40.0],
            "elapsed_seconds": 8.0, "successful_requests_per_second": 1.0,
            "rss_before_kib": {"account_admin": 1000, "gateway": 2000, "apache": 3000},
            "rss_after_kib": {"account_admin": 1100, "gateway": 2100, "apache": 3100},
            "cpu_mean_percent_one_core": 20.0, "production_sla_claim": False,
            "cpu_mean_percent_one_core_by_process": {
                "account_admin": 8.0, "gateway": 7.0, "apache": 5.0},
        })
    return adc, https
