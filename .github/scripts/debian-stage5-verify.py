#!/usr/bin/env python3
"""Fail-closed, exact-head and same-attempt Debian evidence gate."""
import argparse
import copy
import hashlib
import json
import math
import pathlib
import re
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
SPECS = {
    "stage1": ("pilot", "stage1-infrastructure"),
    "stage2-release": ("release", "stage2-cpp"),
    "stage2-address": ("address", "stage2-cpp"),
    "stage2-undefined": ("undefined", "stage2-cpp"),
    "stage2-thread": ("thread", "stage2-cpp"),
    "stage2-fuzz": ("fuzz", "stage2-cpp"),
    "stage3": ("integration", "stage3-integration"),
    "stage4": ("security", "stage4-security-recovery"),
}
SECURITY = {"live-systemd-sandbox", "persistent-systemd-timer", "matched-release-ctest",
            "explicit-rollback", "authenticated-https", "historical-rollback", "dpkg-rollback",
            "package-name-migration", "private-storage-faults", "webadmin-public-browser",
            "native-installer", "disposable-mariadb", "smtp-loopback"}
INTEGRATION = {"npm-production-audit", "npm-full-audit", "webadmin-live-hub",
               "apache-installed-static-preview", "private-acme-renewal", "database-disabled"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def ctest(report, minimum, allowed):
    n, passed = report["registered"], report["passed"]
    skips = report["skipped"]
    require(type(n) is int and type(passed) is int and n >= minimum and isinstance(skips, list)
            and len(skips) == len(set(skips)) and set(skips) <= allowed
            and report["failed"] == 0 and passed + len(skips) == n, "Incomplete CTest evidence")


def node(report, allowed_skips=0):
    require(type(report["tests"]) is int and report["tests"] > 0 and report["pass"] > 0
            and report["tests"] == report["pass"] + report["skipped"]
            and 0 <= report["skipped"] <= allowed_skips
            and all(report[k] == 0 for k in ("fail", "cancelled", "todo")), "Incomplete Node suite")


def browser(report):
    require(type(report["expected"]) is int and report["expected"] > 0
            and all(report[k] == 0 for k in ("unexpected", "flaky", "skipped")), "Incomplete browser suite")


def artifact_name(key, version, run, attempt):
    stage, _, mode = key.partition("-")
    return "-".join(x for x in ("debian", stage, version, mode, run, attempt) if x)


def validate(reports, sha, version, run, attempt, digest):
    require(set(reports) == set(SPECS), "Wrong or missing reports")
    for key, (mode, scope) in SPECS.items():
        report = reports[key]
        expected = {"schema": 1, "source_sha": sha, "guest_os": "debian", "guest_version": version,
                    "architecture": "x86_64", "virtualization": "kvm", "mode": mode, "scope": scope,
                    "host_os": "ubuntu-24.04", "host_runner": "github-hosted",
                    "run_id": run, "run_attempt": attempt, "cloud_image_sha512": digest}
        require(all(report.get(k) == v for k, v in expected.items()), f"Identity mismatch: {key}")
        require(type(report["guest_vcpus"]) is int and report["guest_vcpus"] > 0
                and isinstance(report["guest_kernel"], str) and report["guest_kernel"], f"Missing guest identity: {key}")
    first = reports["stage1"]
    require(first["native_build"] is True and first["systemd_pid1"] is True, "Infrastructure incomplete")
    ctest(reports["stage2-release"], 250, {"beta.05.stage4.rollback"})
    for key in ("stage2-address", "stage2-undefined"):
        ctest(reports[key], 150, {"beta.05.stage4.rollback", "beta.08.postrollback.state"})
    ctest(reports["stage2-thread"], 13, set())
    require(reports["stage2-thread"]["registered"] == 13, "Incorrect TSAN selection")
    fuzz = reports["stage2-fuzz"]["fuzz"]
    limits = {"adc_parser": 32768, "adc_fragments": 32768, "api_http": 4096}
    require(len(fuzz) == 3 and {r["profile"] for r in fuzz} == set(limits), "Missing fuzz profiles")
    for row in fuzz:
        require(row["seed"] == 424242 and row["runs"] >= 1024
                and row["input_max_bytes"] == limits[row["profile"]] and row["rss_limit_mib"] == 512,
                "Incomplete bounded fuzz evidence")
    third = reports["stage3"]
    ctest(third["release_ctest"], 250, {"beta.05.stage4.rollback"})
    node(third["node_tests"], allowed_skips=4)
    browser(third["playwright"])
    require(third["node_version"].startswith("v24.") and set(third["passed_checks"]) == INTEGRATION
            and set(third["webadmin_builds"]) == {"standard", "remote", "public", "enrollment", "stage4-init"},
            "Integration coverage incomplete")
    fourth = reports["stage4"]
    require(set(fourth["passed_checks"]) == SECURITY and fourth["historical_source_sha"] ==
            "5cd7b571fd974cbb7d59d8e4478185ff819e248a", "Security/recovery coverage incomplete")
    node(fourth["storage_faults"])
    require(fourth["storage_faults"]["tests"] == 4, "Missing storage-fault tests")
    fifth = fourth["stage5"]
    require(fifth["ncdc_certificate_pins"] is True and fifth["capacity_claim"] is False
            and fifth["production_approval"] is False, "Invalid Stage V scope")
    node(fifth["node_boundary"])
    browser(fifth["browser"])
    require(set(fifth["endurance"]) == {"adc", "adcs"}, "Incomplete endurance profiles")
    for profile, p99 in (("adc", 200), ("adcs", 500)):
        row = fifth["endurance"][profile]
        require(row["windows"] == 3 and row["requests"] == 96 and row["failures"] == 0
                and row["max_ci_p99_ms"] == p99 and row["min_ci_rps"] == 3.2
                and row["max_ci_rss_growth_kib"] == 32768, "Wrong endurance policy")
        for field in ("observed_max_p99_ms", "observed_min_rps", "observed_rss_growth_kib"):
            require(type(row[field]) in (int, float) and math.isfinite(row[field]) and row[field] >= 0,
                    "Invalid endurance metric")
        require(row["observed_max_p99_ms"] <= p99 and row["observed_min_rps"] >= 3.2
                and row["observed_rss_growth_kib"] <= 32768, "Endurance outside policy")


def collect(directory, sha, version, run, attempt, digest):
    reports, hashes = {}, {}
    for key in SPECS:
        artifact = artifact_name(key, version, run, attempt)
        path = directory / artifact / "summary.json"
        require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 131072,
                f"Missing or invalid artifact: {artifact}")
        raw = path.read_bytes()
        reports[key] = json.loads(raw)
        hashes[artifact + "/summary.json"] = hashlib.sha256(raw).hexdigest()
    validate(reports, sha, version, run, attempt, digest)
    return reports, hashes


def self_test():
    sha, version, run, attempt, digest = "a"*40, "12", "123", "1", "b"*128
    common = {"schema": 1, "source_sha": sha, "guest_os": "debian", "guest_version": version,
              "architecture": "x86_64", "virtualization": "kvm", "host_os": "ubuntu-24.04",
              "host_runner": "github-hosted", "run_id": run, "run_attempt": attempt,
              "cloud_image_sha512": digest, "guest_kernel": "test", "guest_vcpus": 4}
    reports = {k: dict(common, mode=mode, scope=scope) for k, (mode, scope) in SPECS.items()}
    ct = {"registered": 305, "passed": 305, "skipped": [], "failed": 0}
    n = {"tests": 4, "pass": 4, "skipped": 0, "fail": 0, "cancelled": 0, "todo": 0}
    b = {"expected": 1, "unexpected": 0, "flaky": 0, "skipped": 0}
    reports["stage1"].update(native_build=True, systemd_pid1=True)
    for k in ("stage2-release", "stage2-address", "stage2-undefined", "stage2-thread"):
        reports[k].update(ct)
    reports["stage2-thread"].update(registered=13, passed=13)
    reports["stage2-fuzz"]["fuzz"] = [dict(profile=p, seed=424242, runs=1024, input_max_bytes=m, rss_limit_mib=512)
                                     for p,m in (("adc_parser",32768),("adc_fragments",32768),("api_http",4096))]
    reports["stage3"].update(release_ctest=ct, node_tests=n, playwright=b, node_version="v24.0.0",
                             passed_checks=list(INTEGRATION), webadmin_builds=["standard","remote","public","enrollment","stage4-init"])
    endurance = {p: dict(windows=3, requests=96, failures=0, max_ci_p99_ms=m, min_ci_rps=3.2,
                         max_ci_rss_growth_kib=32768, observed_max_p99_ms=10, observed_min_rps=8,
                         observed_rss_growth_kib=0) for p,m in (("adc",200),("adcs",500))}
    reports["stage4"].update(passed_checks=list(SECURITY), historical_source_sha="5cd7b571fd974cbb7d59d8e4478185ff819e248a",
                             storage_faults=n, stage5=dict(ncdc_certificate_pins=True, capacity_claim=False,
                             production_approval=False, node_boundary=n, browser=b, endurance=endurance))
    validate(reports, sha, version, run, attempt, digest)
    for key, field, value in (("stage1","source_sha","0"*40), ("stage2-release","run_attempt","2"),
                              ("stage2-address","failed",1), ("stage2-undefined","cloud_image_sha512","c"*128),
                              ("stage2-thread","skipped",["unexpected"]), ("stage2-fuzz","fuzz",[]),
                              ("stage3","passed_checks",[]), ("stage4","stage5",{})):
        invalid = copy.deepcopy(reports)
        invalid[key][field] = value
        try:
            validate(invalid, sha, version, run, attempt, digest)
        except (ValueError, KeyError, TypeError):
            continue
        raise AssertionError(f"Gate accepted invalid {key}.{field}")
    with tempfile.TemporaryDirectory() as directory:
        try:
            collect(pathlib.Path(directory), sha, version, run, attempt, digest)
        except ValueError:
            pass
        else:
            raise AssertionError("Gate accepted missing artifacts")
    print("PASS Stage V verifier positive and negative regression cases")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    for name in ("input", "output", "sha", "version", "run", "attempt"):
        parser.add_argument("--" + name)
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return
    require(all((args.input,args.output,args.sha,args.version,args.run,args.attempt)), "Missing arguments")
    require(re.fullmatch(r"[a-f0-9]{40}",args.sha) and args.sha != "0"*40 and args.version in ("12","13")
            and re.fullmatch(r"[1-9]\d*",args.run) and re.fullmatch(r"[1-9]\d*",args.attempt), "Invalid identity")
    lock = json.loads((ROOT / ".github/debian-cloud-images.json").read_text())
    digest = lock["images"][args.version]["sha512"]
    require(lock["schema"] == 1 and re.fullmatch(r"[a-f0-9]{128}",digest), "Invalid cloud image lock")
    reports, hashes = collect(pathlib.Path(args.input), args.sha, args.version, args.run, args.attempt, digest)
    output = pathlib.Path(args.output)
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    summary = {"schema": 1, "source_sha": args.sha, "guest_version": args.version, "run_id": args.run,
               "run_attempt": args.attempt, "cloud_image_sha512": digest, "stages": ["I","II","III","IV","V"],
               "status": "pass", "source_report_sha256": hashes, "reports": reports,
               "production_approval": False, "capacity_claim": False}
    path = output / "qualification.json"
    path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    (output / "SHA256SUMS").write_text(hashlib.sha256(path.read_bytes()).hexdigest() + "  qualification.json\n")
    print(f"PASS Debian {args.version} isolated Stage I–V qualification at {args.sha}")


if __name__ == "__main__":
    main()
