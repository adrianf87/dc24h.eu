#!/usr/bin/env python3
"""Fixture-only adapter for native C++20 regression tests.

No unittest methods or assertions live here. The C++ executable owns every
test case and its expectations; this module supplies disposable synthetic
inputs to native C++ and remaining Python production validators.
"""
import copy
import contextlib
import hashlib
import hmac
import json
import io
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
from unittest import mock
import xml.etree.ElementTree as ET

ROOT = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests"))
SHA = "a" * 40


def change(target, changes):
    for item in changes:
        node = target
        for key in item["path"][:-1]:
            node = node[int(key)] if isinstance(node, list) else node[key]
        key = item["path"][-1]
        if item.get("remove"):
            if isinstance(node, list):
                node.pop(int(key))
            else:
                del node[key]
        elif isinstance(node, list):
            node[int(key)] = item["value"]
        else:
            node[key] = item["value"]


def npm(request):
    from native_evidence_bridge import evaluate
    report = {"auditReportVersion": 2, "metadata": {"vulnerabilities": {
        "info": 0, "low": 0, "moderate": 1, "high": 0, "critical": 0, "total": 1}},
        "vulnerabilities": {"synthetic-pkg": {"severity": "moderate", "name": "private-do-not-log"}}}
    change(report, request.get("updates", []))
    return evaluate(ROOT, "npm", {"audit": report, "sha": request.get("sha", SHA),
        "checked": request.get("checked", SHA), "image": request.get("os", "debian-13"),
        "exit": request.get("exit", 0)})


def budget(request):
    from native_process_fixtures.beta06_authenticated_api_process_tests_fixture import restored_login_budget_delay
    token = "ab" * 32
    actor = "42"
    now = 100000
    def entry(name, count):
        key = hmac.new(bytes.fromhex(token), name.encode("ascii"), hashlib.sha256).hexdigest()
        return {"key": key, "count": count, "starts": request.get("started", 60000)}
    state = {"schema": 1, "buckets": [entry("login:global", request.get("global_count", 3)),
                                      entry("login:" + actor, request.get("actor_count", 4))]}
    change(state, request.get("updates", []))
    delay = restored_login_budget_delay(state, request.get("token", token), actor, now)
    return {"delay": delay, "actor_count": state["buckets"][-1]["count"]}


def fuzz(request):
    from native_evidence_bridge import evaluate
    import beta08_fuzz_smoke as old
    image = request.get("os", "ubuntu-22.04")
    records = {name: {"schema": 1, "source_sha": SHA, "os_image": image,
                      "fuzzer_profile": name, "compiler": "clang-libfuzzer",
                      "requested_runs": old.RUNS, "observed_runs": old.RUNS,
                      "seed": old.SEED, "input_max_bytes": 4096, "rss_limit_mib": 512,
                      "timeout_per_input_seconds": 5, "elapsed_seconds": 10.5,
                      "bounded_diagnostic_bytes": old.MAX_LOG_BYTES,
                      "ephemeral_corpus_and_crash_artifacts": True, "sanitizer_findings": 0,
                      "all_required_fuzz_checks_passed": True, "raw_traces_uploaded": False,
                      "production_security_certified": False}
               for name in ("adc_parser", "adc_fragments")}
    change(records, request.get("updates", []))
    return evaluate(ROOT, "fuzz", {"sha": request.get("sha", SHA),
                                   "records": records, "image": image})


def endurance(request):
    import stage4_endurance_gate as gate
    if "source_sha" in request:
        return {"source_sha": gate.required_source_sha(request["source_sha"])}
    def fixture(profile):
        return {"schema": 1, "profile": profile, "target": "127.0.0.1 only",
                "capacity_claim": False, "requests": 32, "success": 32, "failure": 0,
                "error_rate": 0, "p50_ms": 1, "p95_ms": 2, "p99_ms": 3, "max_ms": 3,
                "elapsed_seconds": 4.267, "successful_requests_per_second": 7.5,
                "concurrency": 4, "configured_rate_per_second": 8,
                "target_rss_before_kib": 10000, "target_rss_after_kib": 10100,
                "target_cpu_mean_percent_one_core": 17.5}
    runs = {profile: [fixture(profile) for _ in range(3)] for profile in ("adc", "adcs")}
    reference = json.loads(gate.REFERENCE.read_text())
    if "reference_updates" in request:
        change(reference, request.get("reference_updates", []))
    change(runs, request.get("updates", []))
    return gate.compare(request.get("os", "ubuntu-22.04"), runs, reference)


def supply(request):
    import beta07_supply_chain as gate
    head = subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                                   text=True).strip()
    variant = request.get("variant", "baseline")
    if variant == "baseline":
        source = ROOT
        return gate.inventory(source, request.get("sha", head), request.get("os", "ubuntu-24.04"),
                              request.get("checked", head))
    with tempfile.TemporaryDirectory(prefix="dc24h-native-supply-") as directory:
        source = Path(directory)
        (source / "webadmin").mkdir()
        (source / ".github/workflows").mkdir(parents=True)
        shutil.copyfile(ROOT / "webadmin/package.json", source / "webadmin/package.json")
        lock = json.loads((ROOT / "webadmin/package-lock.json").read_text())
        if variant == "missing-integrity":
            target = next(k for k in lock["packages"] if k.startswith("node_modules/"))
            del lock["packages"][target]["integrity"]
        if variant == "root-version-drift":
            lock["packages"][""]["version"] = "0.6.20"
        (source / "webadmin/package-lock.json").write_text(json.dumps(lock))
        (source / ".github/workflows/pinned.yml").write_text(
            "steps:\n  - uses: actions/checkout@" + "a" * 40 + "\n")
        if variant == "unpinned-yml":
            (source / ".github/workflows/pinned.yml").write_text(
                "steps:\n  - uses: actions/checkout@v5\n")
        if variant == "unpinned-yaml":
            (source / ".github/workflows/unpinned.yaml").write_text(
                "steps:\n  - uses: actions/cache@v4\n")
        return gate.inventory(source, head, "ubuntu-24.04", head)


def browser_xml(names, variant=None):
    tree = ET.Element("testsuite")
    variant = variant or {}
    for name in sorted(names):
        if variant.get("kind") == "missing" and name == variant.get("name"):
            continue
        attrs = {"name": name, "status": "run", "time": "0.1"}
        if name == variant.get("name"):
            if variant.get("kind") == "case_status":
                attrs["status"] = variant["value"]
            if variant.get("kind") == "case_time":
                attrs["time"] = variant["value"]
        case = ET.SubElement(tree, "testcase", attrs)
        if name == variant.get("name") and variant.get("kind") == "case_child":
            ET.SubElement(case, variant["value"])
    if variant.get("kind") == "duplicate":
        ET.SubElement(tree, "testcase", {"name": variant["name"], "time": "0.1"})
    return ET.tostring(tree, encoding="unicode")


def stage1(request):
    import beta07_client_evidence as client
    import beta08_stage1_gate as gate
    image = "ubuntu-24.04"
    client_record = {"package": "ncdc", "version": client.PINS[image],
                     "package_sha256": "b" * 64, "executable_sha256": "c" * 64}
    states = {name: "passed" for name in client.CAPABILITIES.values()}
    previous = client.produce(image, SHA, SHA, client_record, states)
    names = set(client.CAPABILITIES.values())
    for cases in gate.PATCH_CASES.values():
        names.update(cases)
    change(previous, request.get("updates", []))
    xml = browser_xml(names, request.get("xml"))
    with tempfile.TemporaryDirectory(prefix="dc24h-native-stage1-") as directory:
        path = Path(directory) / "ctest.xml"
        path.write_text(xml)
        return gate.verify(path, previous, request.get("sha", SHA),
                           request.get("os", image))


def stage2(request):
    from native_cpp_gate_bridge import result
    image = "ubuntu-24.04"
    restore_flags = (
        "old_browser_cookie_refused", "fresh_password_totp_login_accepted",
        "fresh_private_summary_accepted", "replay_ledger_preserved",
        "revoked_passkey_catalog_restored", "revoked_passkey_login_options_refused",
        "restored_browser_password_passkey_accepted", "restored_browser_summary_accepted",
        "restored_browser_assertion_replay_refused",
        "restored_browser_revoke_invalidated_session",
        "revoked_passkey_persisted_after_restart", "real_browser_webauthn_exercised")
    restored = {"schema": 1, "source_sha": SHA, "os_image": image,
                "evidence": "fresh-mariadb-five-store-real-reauth",
                "production_recovery_claim": False,
                **{key: True for key in restore_flags}}
    auth = {"schema": 1, "source_sha": SHA, "os_image": image,
            "ci_regression_gate_passed": True, "production_capacity_claim": False}
    change({"restored": restored, "auth": auth}, request.get("updates", []))
    names = (
        "real virtual authenticator authenticates after fresh private-file restore and refuses replay",
        "a new password plus TOTP login invalidates the prior sibling view in EN and PL")
    xml = '<testsuites><testsuite tests="2">' + "".join(
        f'<testcase name="{name}" time="0.20" />' for name in names
    ) + '</testsuite></testsuites>'
    variant = request.get("xml", {})
    if variant.get("kind") == "missing":
        xml = xml.replace(names[0], "unrelated")
    elif variant.get("kind") == "duplicate":
        xml = xml.replace("</testsuite>",
                          f'<testcase name="{names[0]}" time="0.2" /></testsuite>')
    elif variant.get("kind") in ("skipped", "failure"):
        xml = xml.replace('time="0.20" />',
                          f'time="0.20"><{variant["kind"]} /></testcase>', 1)
    elif variant.get("kind") == "nan":
        xml = xml.replace('time="0.20" />', 'time="NaN" />', 1)
    with tempfile.TemporaryDirectory(prefix="dc24h-native-stage2-cpp-") as directory:
        root = Path(directory)
        for name, payload in (("restore.json", restored), ("auth.json", auth)):
            (root / name).write_text(json.dumps(payload))
        (root / "browser.xml").write_text(xml)
        return result(ROOT, "beta08_stage2_gate",
                      ["--restore", root / "restore.json", "--auth", root / "auth.json",
                       "--browser", root / "browser.xml", "--sha", request.get("sha", SHA),
                       "--os-image", request.get("os", image)], root / "output.json")


def client(request):
    import beta07_client_evidence as evidence
    image = "ubuntu-24.04"
    states = {name: "passed" for name in evidence.CAPABILITIES.values()}
    package = {"package": "ncdc", "version": evidence.PINS[image],
               "package_sha256": "a" * 64, "executable_sha256": "b" * 64}
    action = request.get("action", "produce")
    if action == "host":
        env = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
               "RUNNER_OS": "Linux"}
        change(env, request.get("updates", []))
        evidence.require_hosted_runner(request.get("os", image), env,
                                       request.get("version", "24.04"))
        return {"hosted_runner_accepted": True}
    if action == "junit":
        variant = request.get("xml", {})
        attrs = variant.get("attrs", 'time="0.3"')
        if variant.get("kind") == "skipped":
            raw = ('<testsuite><testcase name="adc.ncdc" time="0.3"/>'
                   '<testcase name="adcs.ncdc" time="0.1"><skipped/></testcase></testsuite>')
        elif variant.get("kind") == "duplicate":
            raw = ('<testsuite><testcase name="adc.ncdc"/>'
                   '<testcase name="adc.ncdc"/></testsuite>')
        else:
            raw = f'<testsuite><testcase name="adc.ncdc" {attrs}/></testsuite>'
        with tempfile.TemporaryDirectory(prefix="dc24h-native-client-") as directory:
            path = Path(directory) / "junit.xml"
            path.write_text(raw)
            return evidence.collect_tests(path)
    change({"states": states, "package": package}, request.get("updates", []))
    report = evidence.produce(request.get("os", image), request.get("sha", "1" * 40),
                              request.get("checked", "1" * 40), package, states)
    return {"evidence": report,
            "client_states": {name: report["capabilities"][name]["state"]
                              for name in ("DC++", "AirDC++")}}


def buildchain(request):
    from native_evidence_bridge import evaluate
    audit = {"auditReportVersion": 2, "metadata": {"vulnerabilities": {
        "info": 0, "low": 0, "moderate": 1, "high": 0, "critical": 0, "total": 1}},
        "vulnerabilities": {"synthetic-pkg": {"severity": "moderate", "name": "private-do-not-log"}}}
    manifest = {"name": "test-package", "version": "0.9.20", "engines": {"node": ">=22"},
                "dependencies": {"runtime": "1.0.0"},
                "devDependencies": {"ci-build-tool": "2.0.0"}}
    lock = {"name": manifest["name"], "version": manifest["version"],
            "lockfileVersion": 3, "requires": True, "packages": {
                "": copy.deepcopy(manifest),
                "node_modules/runtime": {"version": "1.0.0",
                    "resolved": "https://registry.npmjs.org/runtime/-/runtime-1.0.0.tgz",
                    "integrity": "sha512-" + "a" * 44},
                "node_modules/ci-build-tool": {"version": "2.0.0", "dev": True,
                    "resolved": "https://registry.npmjs.org/ci-build-tool/-/ci-build-tool-2.0.0.tgz",
                    "integrity": "sha512-" + "a" * 44}}}
    values = {"audit": audit, "manifest": manifest, "lock": lock}
    change(values, request.get("updates", []))
    raw_lock = json.dumps(lock).encode()
    raw_manifest = json.dumps(manifest).encode()
    action = request.get("action", "evaluate")
    if action == "locked":
        return evaluate(ROOT, "buildchain", {"action": "locked",
            "manifest": raw_manifest.decode(), "lock": raw_lock.decode()})
    if action == "collect":
        captured = {}
        with tempfile.TemporaryDirectory(prefix="dc24h-native-buildchain-") as directory:
            # Exercise the native owned command using a private fake npm binary.
            # Its invocation is still fixed by production C++.
            folder = Path(directory)
            (folder / "webadmin").mkdir()
            fake = folder / "npm"
            audit_data = b"x" * (4 * 1024 * 1024 + 1) if request.get("oversize") else json.dumps(audit).encode()
            fake.write_text("#!/bin/sh\nprintf '%s\\n' \"$*\" > \"$CI_AUDIT_ARGS_FILE\"\ncat \"$CI_AUDIT_DATA_FILE\"\n")
            fake.chmod(0o700)
            (folder / "audit.data").write_bytes(audit_data)
            (folder / "manifest.json").write_bytes(raw_manifest)
            (folder / "lock.json").write_bytes(raw_lock)
            invocation = folder / "args.txt"
            from native_cpp_gate_bridge import executable
            binary = executable(ROOT, "beta08_build_chain_audit")
            env = {**os.environ, "PATH": str(folder) + os.pathsep + os.environ.get("PATH", ""),
                   "CI_EVIDENCE_TEST_SHA": SHA, "CI_AUDIT_ARGS_FILE": str(invocation),
                   "CI_AUDIT_DATA_FILE": str(folder / "audit.data")}
            shutil.copy2(folder / "manifest.json", folder / "webadmin/package.json")
            shutil.copy2(folder / "lock.json", folder / "webadmin/package-lock.json")
            proc = subprocess.run([str(binary), "--root", str(folder), "--sha", SHA,
                "--os-image", "debian-13", "--output", str(folder / "output.json")],
                env=env, capture_output=True, timeout=30)
            if proc.returncode:
                raise ValueError("Native full audit rejected oversized/malformed data")
            captured = {"command": ["npm", *invocation.read_text().split()],
                        "cwd": str(folder / "webadmin"), "timeout": 180,
                        "stderr_devnull": True}
            return {"report": audit, "status": 0, "invocation": captured}
    if request.get("bad_lock") == "empty":
        raw_lock = b""
    elif request.get("bad_lock") == "partial":
        raw_lock = json.dumps({"packages": {"node_modules/runtime": {}}}).encode()
    return evaluate(ROOT, "buildchain", {"audit": audit, "sha": SHA,
        "checked": request.get("checked", SHA), "image": "debian-13",
        "exit": request.get("exit", 0), "lock": raw_lock.decode(),
        "manifest": raw_manifest.decode()})


def fuzzsmoke(request):
    import beta08_fuzz_smoke as gate
    action = request.get("action", "classify")
    if action == "classify":
        observed = gate.classify(request.get("code", 0),
                                 request.get("log", "#1024 DONE cov: 100").encode(),
                                 request.get("elapsed", 4.2))
        return {"observed": observed}
    if action == "main":
        with tempfile.TemporaryDirectory(prefix="dc24h-native-fuzz-main-") as directory:
            root = Path(directory)
            binary = root / "fuzzer"
            binary.touch()
            corpus = root / "corpus"
            corpus.mkdir()
            output = root / "summary.json"
            image = request.get("os", "ubuntu-22.04")
            release = request.get("release", "22.04")
            env = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
                   "RUNNER_OS": "Linux"}
            change(env, request.get("updates", []))
            args = ["--root", str(root), "--binary", str(binary), "--corpus", str(corpus),
                    "--sha", SHA, "--output", str(output), "--os-image", image]
            with (mock.patch.dict(os.environ, env),
                  mock.patch.object(gate.subprocess, "check_output", return_value=SHA.encode()),
                  mock.patch.object(gate, "run_bounded", return_value=(gate.RUNS, 1.0)) as runner,
                  mock.patch.object(gate.platform, "freedesktop_os_release",
                                    return_value={"ID": request.get("distro", "ubuntu"),
                                                  "VERSION_ID": release})):
                try:
                    gate.main(args)
                    return {"allowed": True, "run_calls": runner.call_count,
                            "report": json.loads(output.read_text())}
                except SystemExit:
                    return {"allowed": False, "run_calls": runner.call_count}
    if action == "bounded":
        with tempfile.TemporaryDirectory(prefix="dc24h-native-fuzz-run-") as directory:
            root = Path(directory)
            corpus = root / "corpus"
            corpus.mkdir()
            seed = corpus / "seed"
            seed.write_bytes(b"BSUP ADBASE ADC/1.0\n")
            fake = root / "fake-fuzzer"
            if request.get("variant") == "huge-log":
                fake.write_text('#!/bin/sh\nhead -c 1200000 /dev/zero >&2\nprintf "#1024 DONE\\n" >&2\n')
            else:
                fake.write_text('#!/bin/sh\nprintf "#1024 DONE\\n" >&2\ntouch "$PWD/secret-crash"\n')
            fake.chmod(0o700)
            if request.get("variant") == "symlink":
                (corpus / "alias").symlink_to(seed)
            observed, elapsed = gate.run_bounded(fake, corpus)
            return {"observed": observed, "elapsed": elapsed,
                    "corpus_names": sorted(p.name for p in corpus.iterdir()),
                    "root_names": sorted(p.name for p in root.iterdir())}
    raise ValueError("Unknown bounded fuzz action")


def osprov(request):
    import beta09_os_provenance as gate
    hosted = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
              "RUNNER_OS": "Linux"}
    apt = "".join(f"{name}:amd64\t1.2.3-1ubuntu2\n" for name in gate.REQUIRED_APT)
    variant = request.get("variant")
    if variant == "missing-ncdc":
        apt = apt.replace("ncdc:amd64\t1.2.3-1ubuntu2\n", "")
    elif variant == "duplicate-gxx":
        apt += "g++:amd64\t1.2.3-1ubuntu2\n"
    elif variant == "wrong-path":
        apt = apt.replace("libssl-dev", "../libssl-dev")
    elif variant == "untrusted-version":
        apt = apt.replace("cmake:amd64\t1.2.3-1ubuntu2", "cmake:amd64\tunstable version")
    elif variant == "extra-architecture":
        apt += "g++:i386\t1.2.3\n"
    args = {"root": Path("/synthetic"), "sha": SHA, "checked_out": SHA,
            "image": "ubuntu-24.04", "os_version": "24.04", "environment": hosted,
            "apt_raw": apt, "compiler": "13.3.0", "node": "v22.14.0",
            "npm": "10.9.0", "cmake": "3.28.3"}
    change(args, request.get("updates", []))
    inventory = lambda *_: {"npm_lock_sha256": "b" * 64,
                              "npm_transitive_locked_packages": 100,
                              "pinned_actions": ["actions/checkout@" + "c" * 40]}
    with mock.patch.object(gate.supply, "inventory", side_effect=inventory):
        return gate.evaluate(**args)


def security_envelope(request):
    from native_evidence_bridge import evaluate
    import beta07_ubuntu_perf_matrix as matrix
    import beta09_os_provenance as host
    from native_policy_fixtures import data
    adc, https = data()
    summary = matrix.evaluate(SHA, "ubuntu-24.04", adc, https)
    locked = evaluate(ROOT, "transport08", {"sha": SHA, "image": "ubuntu-24.04",
        "adc": json.dumps(adc), "https": json.dumps(https), "summary": summary,
        "compiler": "13.3.0", "node": "v22.14.0", "lock": "b" * 64})
    cases = ("adc.login.process", "adc.close.process", "transfers.protocol.process",
             "adcs.tls_security.process", "systemd.sandbox")
    fault = {"schema": 1, "source_sha": SHA, "os_image": "ubuntu-24.04",
             "required_cases": list(cases),
             "case_seconds": {case: 1.0 for case in cases},
             "all_required_fault_cases_passed": True, "production_sla_claim": False}
    provenance = {"schema": 1, "source_sha": SHA, "os_image": "ubuntu-24.04",
                  "runner_environment": "github-hosted", "compiler_version": "13.3.0",
                  "node_version": "v22.14.0", "npm_lock_sha256": "b" * 64,
                  "selected_public_apt_versions": {name: "1.0" for name in host.REQUIRED_APT},
                  "apt_full_installed_inventory_sha256": "c" * 64,
                  "apt_repository_snapshot_immutable": False,
                  "fully_reproducible_os_build": False}
    parts = [adc, https, locked, fault, provenance]
    change(parts, request.get("updates", []))
    if request.get("nan") == "p50":
        adc["windows"]["adc"][0]["p50_ms"] = float("nan")
    if request.get("nan") == "fault":
        fault["case_seconds"][cases[0]] = float("nan")
    return evaluate(ROOT, "security", {"sha": SHA, "image": "ubuntu-24.04",
        "adc": adc, "https": https, "transport": locked, "fault": fault,
        "provenance": provenance})


def stage09_1(request):
    import beta07_client_evidence as client
    import beta08_stage1_gate as old
    import beta09_stage1_gate as gate
    image = "ubuntu-24.04"
    head = "c" * 40
    package = {"package": "ncdc", "version": client.PINS[image],
               "package_sha256": "a" * 64, "executable_sha256": "b" * 64}
    report = client.produce(image, head, head, package,
                            {test: "passed" for test in client.CAPABILITIES.values()})
    names = set(client.CAPABILITIES.values())
    names.update(*old.PATCH_CASES.values())
    names.update(*gate.PATCH_CASES.values())
    change(report, request.get("updates", []))
    xml = browser_xml(names, request.get("xml"))
    with tempfile.TemporaryDirectory(prefix="dc24h-native-stage09-") as directory:
        path = Path(directory) / "ctest.xml"
        path.write_text(xml)
        return gate.verify(path, report, request.get("sha", head), image)


def stage09_3(request):
    from native_cpp_gate_bridge import result
    image = "ubuntu-24.04"
    head = "a" * 40
    dpkg_proofs = (
        "actual_dpkg_installed_upgrade_downgrade",
        "valid_postinst_failure_required_explicit_previous_package_recovery",
        "previous_executable_hash_and_version_matched",
        "fresh_sql_and_five_store_preflight_succeeded",
        "independently_pinned_offline_hmac_and_anti_reuse_gate",
        "reopened_node_totp_revocation_audit_and_budget_state",
        "historical_maintenance_binary_installed_and_hashed",
        "historical_maintenance_actual_password_totp_and_browser_passkey",
        "historical_maintenance_pinned_status_adapter_ci_only",
        "historical_maintenance_independent_matched_v11_five_store_recovery",
        "actual_systemd_old_cpp_maintenance_start_restart_stop")
    node_proofs = (
        "compiled_node_production_only_dependencies", "actual_systemd_start_restart_stop",
        "unprivileged_systemd_service", "loopback_only_listener",
        "private_owner_only_five_file_state", "hardened_systemd_unit_properties")
    dpkg = {"schema": 1, "source_sha": head, "os_image": image,
            **dict.fromkeys(dpkg_proofs, True),
            "production_package_or_rollback_claim": False}
    node = {"schema": 1, "source_sha": head, "os_image": image,
            **dict.fromkeys(node_proofs, True),
            "production_service_changed": False}
    change({"dpkg": dpkg, "node": node}, request.get("updates", []))
    with tempfile.TemporaryDirectory(prefix="dc24h-native-stage09-3-") as directory:
        folder = Path(directory)
        sql, web = folder / "dpkg.json", folder / "node.json"
        sql.write_text(json.dumps(dpkg))
        web.write_text(json.dumps(node))
        return result(ROOT, "beta09_stage3_gate",
                      ["--dpkg", sql, "--systemd-node", web,
                       "--sha", request.get("sha", head), "--os-image", image],
                      folder / "output.json")


def release07(request):
    from native_evidence_bridge import evaluate
    import beta07_ubuntu_perf_matrix as performance
    from native_policy_fixtures import artificial_complete_manifest
    with tempfile.TemporaryDirectory(prefix="dc24h-native-release07-") as directory:
        root = Path(directory)
        checkout, reports = root / "checkout", root / "reports"
        for name, label in {
            "CMakeLists.txt": 'set(DC24H_VERSION "beta-0.7.20")',
            "webadmin/src/lib/status.ts": 'WEBADMIN_VERSION = "beta-0.7.20"',
            "README.md": "Current development version: beta-0.7.20",
            "CHANGELOG.md": "beta-0.7.20",
            "doc/us/BETA_0.7_STAGE_V.md": "NO-GO",
            "doc/pl/BETA_0.7_STAGE_V.md": "NO-GO",
        }.items():
            target = checkout / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(label)
        package = {"name": "dc24h-webadmin", "version": "0.7.20"}
        (checkout / "webadmin/package.json").write_text(json.dumps(package))
        (checkout / "webadmin/package-lock.json").write_text(json.dumps({
            **package, "packages": {"": package}}))
        lock_sha = hashlib.sha256((checkout / "webadmin/package-lock.json").read_bytes()).hexdigest()
        for image in ("ubuntu-22.04", "ubuntu-24.04", "ubuntu-26.04"):
            folder = reports / image
            folder.mkdir(parents=True)
            fixtures = {
                "beta07-supply-chain.json": {"npm_lock_sha256": lock_sha,
                    "npm_transitive_locked_packages": 1, "npm_registry_integrity_entries": 1,
                    "sbom_components": [{"package": "public-pkg", "version": "1.2.3",
                                         "integrity_sha256": "c" * 64}],
                    "pinned_actions": ["actions/checkout@" + "b" * 40]},
                "beta07-npm-audit.json": {"production_dependencies_audited": True,
                    "advisory_totals": {"high": 0, "critical": 0},
                    "unreviewed_high_or_critical": 0, "raw_advisories_exported": False},
                "beta07-transport-performance.json": {"profiles": {
                    name: {"windows": 3, "samples": 3 * policy["requests"],
                           "failed_requests": 0, "ci_regression_envelope_passed": True,
                           "max_observed_p99_ms": 20, "min_success_rps": policy["min_rps"],
                           "max_cpu_percent_one_core": 20, "rss_growth_kib": 1024}
                    for name, policy in performance.POLICY.items()},
                    "within_profile_windows_comparable": True,
                    "production_capacity_or_sla_claim": False},
                "beta07-bounded-faults.json": {"required_cases": list(("adc.login.process", "adc.close.process", "transfers.protocol.process", "adcs.tls_security.process", "systemd.sandbox")),
                    "case_seconds": {name: 2.0 for name in ("adc.login.process", "adc.close.process", "transfers.protocol.process", "adcs.tls_security.process", "systemd.sandbox")},
                    "case_terminal_bound_seconds": 240.0,
                    "read_only_aggregate_evidence": True,
                    "all_required_fault_cases_passed": True, "production_sla_claim": False},
                "beta07-dpkg-rollback.json": {"actual_dpkg_installed_upgrade_downgrade": True,
                    "fresh_sql_and_five_store_preflight_succeeded": True,
                    "production_package_or_rollback_claim": False},
                "stage1-matched-recovery.json": {"matched_restore_completed": True,
                    "fresh_rollback_completed": True, "production_sla_claim": False},
                "beta06-integrated-chaos.json": {"ci_regression_gate_passed": True,
                    "production_claim": False},
            }
            for name, payload in fixtures.items():
                (folder / name).write_text(json.dumps({"schema": 1, "source_sha": SHA,
                                                     "os_image": image, **payload}))
        manifest = artificial_complete_manifest()
        change(manifest, request.get("manifest_updates", []))
        if "report_file" in request:
            target = reports / "ubuntu-22.04" / request["report_file"]
            if request.get("missing_report"):
                target.unlink()
            else:
                report = json.loads(target.read_text())
                change(report, request.get("report_updates", []))
                if request.get("nan_path"):
                    node = report
                    for key in request["nan_path"][:-1]:
                        node = node[int(key)] if isinstance(node, list) else node[key]
                    node[request["nan_path"][-1]] = float("nan")
                target.write_text(json.dumps(report))
        if "package_version" in request:
            (checkout / "webadmin/package.json").write_text(json.dumps({
                "name": "dc24h-webadmin", "version": request["package_version"]}))
        return evaluate(ROOT, "release07", {"manifest": manifest, "sha": SHA,
            "reports": str(reports), "root": str(checkout)})


def stage6(request):
    import dc24h_stage6_preflight as gate
    action = request.get("action", "base")
    if action == "base":
        result = gate.evaluate(ROOT, request.get("sha", SHA), request.get("os", "ubuntu-22.04"))
        return {"report": result, "serialized_length": len(json.dumps(result)),
                "active_display_expected": len(gate.ACTIVE_DISPLAY)}
    files = set(gate.ACTIVE_DISPLAY) | {
        "src/api/server.cpp", "webadmin/src/lib/status.ts", "webadmin/src/App.tsx",
        "webadmin/src/remote/RemoteApp.tsx", "webadmin/src/languages/us/index.ts",
        "webadmin/src/languages/pl/index.ts", "webadmin/server/remote-webauthn.ts",
        "webadmin/server/remote-gateway.ts", "config/dc24h.service.example",
        "config/apache2-webadmin-https.conf.example", "config/dc24h.sysusers.example",
        "webadmin/package.json", "webadmin/package-lock.json", "README.md"
    } | {".github/workflows/" + name for name in gate.WORKFLOWS}
    with tempfile.TemporaryDirectory(prefix="dc24h-native-stage6-") as directory:
        scratch = Path(directory)
        for name in files:
            target = scratch / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, target)
        if "mutation" in request:
            spec = request["mutation"]
            target = scratch / spec["filename"]
            value = target.read_text()
            if spec["old"] not in value:
                raise AssertionError("Missing fixture marker: " + spec["filename"])
            target.write_text(value.replace(spec["old"], spec["new"], 1))
        result = gate.evaluate(scratch, SHA, "ubuntu-22.04")
        return {"report": result, "serialized_length": len(json.dumps(result))}


def migration4(request):
    import beta07_ci_deb as deb
    import beta06_previous_version_rollback as previous
    import dc24h_stage4_migration_gate as gate
    sha = "b" * 40
    image = "ubuntu-24.04"
    report = {"schema": 1, "source_sha": sha, "previous_sha": previous.PREVIOUS_SHA,
              "os_image": image, "legacy_package": deb.LEGACY_PACKAGE,
              "twilight_package": deb.PACKAGE, "legacy_hub_sha256": "c" * 64,
              "twilight_hub_sha256": "d" * 64,
              "production_deployment_or_migration_claim": False,
              **{name: True for name in gate.PROOFS}}
    if request.get("proof"):
        key = gate.PROOFS[request["proof_index"]] if "proof_index" in request else request["proof"]
        if request.get("remove_proof"):
            del report[key]
        else:
            report[key] = False
    change(report, request.get("updates", []))
    with tempfile.TemporaryDirectory(prefix="dc24h-native-migration4-") as directory:
        path = Path(directory) / "report.json"
        result = Path(directory) / "output.json"
        path.write_text(json.dumps(report))
        if request.get("cli"):
            args = [sys.executable, str(ROOT / "scripts/dc24h_stage4_migration_gate.py"),
                    "--report", str(path), "--sha", sha, "--os-image", image,
                    "--output", str(result)]
            env = dict(os.environ)
            env.pop("PYTHONPATH", None)
            proc = subprocess.run(args, cwd=ROOT, env=env, capture_output=True, timeout=30)
            return {"exit": proc.returncode,
                    "source_sha": json.loads(result.read_text()).get("source_sha") if result.exists() else None}
        return gate.evaluate(path, request.get("sha", sha), request.get("os", image))


def recoveryauth(request):
    import beta08_recovery_auth as auth
    from native_policy_next_fixtures import pair_fixture as offline_fixture
    with tempfile.TemporaryDirectory(prefix="dc24h-native-recoveryauth-") as directory:
        root = Path(directory)
        dump, snapshot, pair_dir = offline_fixture(root)
        auth.pair.create_pair(dump, snapshot, pair_dir, SHA)
        trust = root / "independent-trust"
        trust.mkdir(mode=0o700)
        key = trust / "key"
        auth.private.write_private(trust, "key", os.urandom(32))
        ledger = trust / "accepted-pairs"
        auth.initialize_ledger(ledger)
        detached = root / "auth"
        detached.mkdir(mode=0o700)
        fingerprint = auth.sign(pair_dir, key, detached)
        args = (dump, snapshot, pair_dir, SHA, detached, key, fingerprint, ledger)
        action = request.get("action", "baseline")
        if action == "baseline":
            before = (dump.read_bytes(), (pair_dir / auth.pair.NAME).read_bytes())
            first = auth.verify(*args)
            untouched = ledger.read_bytes() == b""
            second = auth.verify(*args, consume=True)
            inputs_preserved = (dump.read_bytes(), (pair_dir / auth.pair.NAME).read_bytes()) == before
            replay_denied = 0
            for consume in (False, True):
                try:
                    auth.verify(*args, consume=consume)
                except ValueError as error:
                    if "already accepted" in str(error):
                        replay_denied += 1
            return {"first": first, "second": second, "ledger_initially_empty": untouched,
                    "inputs_preserved": inputs_preserved, "restore_created": (root / "restore").exists(),
                    "replay_denied": replay_denied}
        if action == "unknown-key":
            return auth.verify(dump, snapshot, pair_dir, SHA, detached, key, "0" * 32, ledger)
        if action == "other-key":
            other = trust / "other-key"
            auth.private.write_private(trust, other.name, os.urandom(32))
            return auth.verify(dump, snapshot, pair_dir, SHA, detached, other, fingerprint, ledger)
        if action == "bad-schema":
            tag = detached / auth.NAME
            doc = json.loads(tag.read_bytes())
            doc["schema"] = 2
            tag.write_text(json.dumps(doc) + "\n")
            return auth.verify(*args)
        if action == "altered-dump":
            dump.write_bytes(b"tampered offline SQL")
            return auth.verify(*args)
        if action == "corrupt-ledger":
            ledger.write_bytes(b"not-a-hex-fingerprint\n")
            return auth.verify(*args)
        if action == "missing-ledger":
            ledger.unlink()
            return auth.verify(*args)
        if action == "duplicate-ledger":
            auth.initialize_ledger(ledger)
        if action == "cli":
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                rc = auth.main(["verify", "--mariadb-dump", str(dump),
                                "--private-snapshot", str(snapshot),
                                "--pair-directory", str(pair_dir),
                                "--auth-directory", str(detached),
                                "--trusted-key", str(key),
                                "--expected-key-id", "0" * 32,
                                "--commit-sha", SHA, "--ledger", str(ledger),
                                "--ack-isolated"])
            return {"exit": rc, "path_exposed": str(root) in stderr.getvalue(),
                    "secret_exposed": key.read_bytes().hex() in stderr.getvalue()}
        raise ValueError("Unknown authenticated recovery fixture operation")


def release09(request):
    from native_evidence_bridge import evaluate
    import beta07_ubuntu_perf_matrix as matrix
    import beta09_os_provenance as host
    with tempfile.TemporaryDirectory(prefix="dc24h-native-release09-") as directory:
        root = Path(directory)
        source, reports, hardening = root / "source", root / "reports", root / "hardening"
        entries = {
            "CMakeLists.txt": 'project(dc24h VERSION 0.9.20 LANGUAGES CXX)\nset(DC24H_VERSION "beta-0.9.20")',
            "webadmin/src/lib/status.ts": 'WEBADMIN_VERSION = "beta-0.9.20"',
            "webadmin/tests/remote-incident-journal.test.ts": 'version: "beta-0.9.20"',
            "README.md": "Current development version: beta-0.9.20",
            "doc/README.md": "Current development version: beta-0.9.20",
            "webadmin/README.md": "beta-0.9.20",
            "CHANGELOG.md": "beta-0.9.17–beta-0.9.20",
            "doc/us/BETA_0.9_STAGE_V.md": "NO-GO", "doc/pl/BETA_0.9_STAGE_V.md": "NO-GO",
        }
        for name, value in entries.items():
            path = source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(value)
        package = {"name": "dc24h-webadmin", "version": "0.9.20",
                   "dependencies": {"runtime": "1.0.0"}, "devDependencies": {"build": "2.0.0"}}
        (source / "webadmin/package.json").write_text(json.dumps(package))
        lock = {"name": package["name"], "version": package["version"],
                "lockfileVersion": 3, "requires": True,
                "packages": {"": package,
                    "node_modules/runtime": {"version": "1.0.0",
                        "resolved": "https://registry.npmjs.org/runtime/-/runtime-1.0.0.tgz",
                        "integrity": "sha512-" + "a" * 44},
                    "node_modules/build": {"version": "2.0.0", "dev": True,
                        "resolved": "https://registry.npmjs.org/build/-/build-2.0.0.tgz",
                        "integrity": "sha512-" + "a" * 44}}}
        (source / "webadmin/package-lock.json").write_text(json.dumps(lock))
        lock_sha = hashlib.sha256((source / "webadmin/package-lock.json").read_bytes()).hexdigest()
        profiles = {name: {"windows": 3, "samples": 3 * policy["requests"],
                           "failed_requests": 0, "ci_regression_envelope_passed": True,
                           "max_observed_p99_ms": 10, "min_success_rps": 8.0,
                           "max_cpu_percent_one_core": 10, "rss_growth_kib": 1024}
                    for name, policy in matrix.POLICY.items()}
        for image in ("ubuntu-22.04", "ubuntu-24.04", "ubuntu-26.04"):
            folder = reports / image
            folder.mkdir(parents=True)
            common = {"schema": 1, "source_sha": SHA, "os_image": image}
            records = {
                "beta09-os-provenance.json": {"npm_lock_sha256": lock_sha,
                    "runner_environment": "github-hosted", "fully_reproducible_os_build": False,
                    "apt_repository_snapshot_immutable": False,
                    "selected_public_apt_versions": {name: "1.0" for name in host.REQUIRED_APT},
                    "apt_full_installed_inventory_sha256": "c" * 64,
                    "compiler_version": "13.3.0", "node_version": "v22.14.0"},
                "beta08-transport-evidence.json": {"npm_lock_sha256": lock_sha,
                    "compiler_version": "13.3.0", "node_version": "v22.14.0", "profiles": profiles},
                "beta09-security-envelope.json": {"npm_lock_sha256": lock_sha,
                    "apt_full_installed_inventory_sha256": "c" * 64, "profiles": profiles,
                    "within_profile_regression_envelope_passed": True,
                    "all_required_faults_bounded": True,
                    "across_protocol_capacity_equivalence": False,
                    "production_sla_or_capacity_approved": False},
                "beta08-build-chain-audit.json": {"npm_lock_sha256": lock_sha,
                    "runtime_and_build_chain_audited": True,
                    "scope_enforced_by_invoking_npm": True,
                    "unreviewed_high_or_critical": 0, "dependency_exceptions": [],
                    "raw_advisories_exported": False},
                "beta09-stage3-gate.json": {
                    "beta_0_9_9_old_installed_cpp_auth_browser_verified": True,
                    "beta_0_9_10_private_dirfd_regressions_required_in_unit_job": True,
                    "beta_0_9_11_hmac_six_component_recovery_verified": True,
                    "beta_0_9_12_actual_systemd_cpp_and_node_ci_verified": True,
                    "production_deployment_or_rollback_proven": False},
                "beta09-systemd-node.json": {
                    "compiled_node_production_only_dependencies": True,
                    "actual_systemd_start_restart_stop": True,
                    "unprivileged_systemd_service": True, "loopback_only_listener": True,
                    "private_owner_only_five_file_state": True,
                    "hardened_systemd_unit_properties": True,
                    "production_service_changed": False},
            }
            for name, values in records.items():
                (folder / name).write_text(json.dumps({**common, **values}))
        hardening_target = hardening / "ubuntu-24.04"
        hardening_target.mkdir(parents=True)
        (hardening_target / "tsan-provenance.json").write_text(json.dumps({
            "schema": 1, "source_sha": SHA, "os_image": "ubuntu-24.04",
            "result": "passed", "suite": "beta08-tsan", "tests": 8}))
        (hardening_target / "beta09-fuzz-envelope.json").write_text(json.dumps({
            "schema": 1, "source_sha": SHA, "os_image": "ubuntu-24.04",
            "both_required_fuzz_checks_passed": True,
            "distinct_fuzzer_profiles": ["adc_parser", "adc_fragments"],
            "required_runs": 2048, "observed_runs": 2048,
            "sanitizer_findings": 0, "raw_inputs_exported": False}))
        github = None
        if request.get("github_mode"):
            mode = request["github_mode"]
            github = {"source_sha": SHA, "mode": mode,
                "repository": "adrianf87/dc24h.eu-high-starter",
                "branch": {"pr": "beta-0.9.x-stage-full",
                           "fix-pass": "beta-0.9.x-stage-full-fix-pass", "main": "main"}[mode],
                "github_api_metadata_verified": True,
                "artifact_sha256_independently_verified": True,
                "downloaded_artifact_count": 19, "raw_credentials_exported": False,
                "production_deployment_authorized": False,
                "workflow_run_ids": {name: {"id": index, "attempt": 1} for index, name in enumerate((
                    "build.yml", "stage4-ubuntu-vm-validation.yml", "beta07-codeql.yml",
                    "beta08-hardening.yml", "beta09-stage4-storage.yml"), start=1)},
                "owner_release_approval": False, "merge_authorized": False}
            change(github, request.get("github_updates", []))
        if "report_file" in request:
            target = reports / "ubuntu-22.04" / request["report_file"]
            report = json.loads(target.read_text())
            change(report, request.get("report_updates", []))
            if "nan_path" in request:
                node = report
                for key in request["nan_path"][:-1]:
                    node = node[key]
                node[request["nan_path"][-1]] = float("nan")
            target.write_text(json.dumps(report))
            if request.get("missing_report"):
                target.unlink()
        if request.get("package_unpinned"):
            package["dependencies"]["runtime"] = "^1.0.0"
            (source / "webadmin/package.json").write_text(json.dumps(package))
        return evaluate(ROOT, "release09", {"root": str(source),
            "sha": request.get("sha", SHA), "reports": str(reports),
            "hardening": str(hardening), "github": github})


def completion07(request):
    from native_evidence_bridge import evaluate
    from native_policy_fixtures import artificial_complete_manifest
    manifest = artificial_complete_manifest()
    change(manifest, request.get("updates", []))
    if request.get("variant") == "duplicate-job":
        manifest["jobs"].append(copy.deepcopy(manifest["jobs"][0]))
    return evaluate(ROOT, "completion07", {"manifest": manifest, "sha": SHA})


def perfmatrix(request):
    import beta07_ubuntu_perf_matrix as gate
    from native_policy_fixtures import data
    adc, https = data()
    change({"adc": adc, "https": https}, request.get("updates", []))
    if request.get("nan") == "p50":
        adc["windows"]["adc"][0]["p50_ms"] = float("nan")
    return gate.evaluate(SHA, "ubuntu-24.04", adc, https)


def transport08(request):
    import beta07_ubuntu_perf_matrix as matrix
    from native_evidence_bridge import evaluate
    from native_policy_fixtures import data
    adc, https = data()
    summary = matrix.evaluate(SHA, "ubuntu-24.04", adc, https)
    change(summary, request.get("updates", []))
    adc_raw, https_raw = json.dumps(adc).encode(), json.dumps(https).encode()
    if request.get("variant") == "failed-https":
        https_raw = https_raw.replace(b'"failure": 0', b'"failure": 1')
    return evaluate(ROOT, "transport08", {"sha": SHA, "image": "ubuntu-24.04",
        "adc": adc_raw.decode(), "https": https_raw.decode(), "summary": summary,
        "compiler": request.get("compiler", "13.3.0"),
        "node": request.get("node", "v22.14.0"), "lock": request.get("lock", "b" * 64)})


def recovery07(request):
    import beta07_recovery_preflight as gate
    from native_policy_next_fixtures import pair_fixture as offline_fixture
    with tempfile.TemporaryDirectory(prefix="dc24h-native-recovery07-") as directory:
        root = Path(directory)
        dump, snapshot, pair_dir = offline_fixture(root)
        identities = gate.expected_migration_identities()
        rows = ",".join(
            f"({version},'{name.decode()}','{checksum.decode()}','2026-11-24 00:00:00','applied')"
            for version, (name, checksum) in identities.items())
        dump.write_text("CREATE TABLE `dc24h_schema_migrations` (\n"
                        "  `version` int unsigned NOT NULL\n);\n"
                        f"INSERT INTO `dc24h_schema_migrations` VALUES {rows};\n")
        gate.pair.create_pair(dump, snapshot, pair_dir, SHA)
        sql, gateway = root / "new-sql", root / "new-gateway"
        action = request.get("action", "base")
        if action == "base":
            report = gate.preflight(dump, snapshot, pair_dir, SHA, sql, gateway)
            return {"report": report, "sql_created": sql.exists(),
                    "gateway_created": gateway.exists(),
                    "root_path_exposed": str(root) in str(report)}
        if action == "target":
            variant = request["variant"]
            if variant == "existing-sql":
                sql.mkdir(mode=0o700)
                (sql / "existing-data").write_bytes(b"keep-existing-records")
            elif variant == "snapshot-nested":
                sql = snapshot / "nested"
            elif variant == "pair-nested":
                sql = pair_dir / "nested"
            elif variant == "dangling":
                sql = root / "dangling"
                sql.symlink_to(root / "does-not-exist")
            elif variant == "nested-destination":
                gateway = sql / "inside"
            elif variant == "alias-parent":
                parent = root / "owned-parent"
                (parent / "private-child").mkdir(parents=True, mode=0o700)
                alias = root / "indirect"
                alias.symlink_to(parent, target_is_directory=True)
                gateway = alias / "private-child" / "new-state"
            else:
                raise ValueError("Unknown target variant")
            return gate.preflight(dump, snapshot, pair_dir, SHA, sql, gateway)
        if action == "wrong-sha":
            return gate.preflight(dump, snapshot, pair_dir, "b" * 40, sql, gateway)
        if action == "tampered-sql":
            dump.write_bytes(b"changed SQL generation\n")
            return gate.preflight(dump, snapshot, pair_dir, SHA, sql, gateway)
        if action == "missing-private":
            (snapshot / "replay.jsonl").unlink()
            return gate.preflight(dump, snapshot, pair_dir, SHA, sql, gateway)
        if action == "sql-forged":
            original = dump.read_bytes()
            variant = request["variant"]
            if variant == "no-migrations":
                dump.write_bytes(b"CREATE TABLE `fixture` (id INT);\n")
            elif variant == "wrong-version":
                dump.write_bytes(original.replace(b"(11,'hub_service_audit'", b"(12,'hub_service_audit'"))
            elif variant == "not-applied":
                dump.write_bytes(original.replace(b"'applied')", b"'applying')", 1))
            elif variant == "wrong-name":
                dump.write_bytes(original.replace(identities[11][0], b"unrelated_catalog", 1))
            elif variant == "wrong-checksum":
                dump.write_bytes(original.replace(identities[11][1], b"f" * 64, 1))
            elif variant == "fractional":
                dump.write_bytes(original.replace(b"),(2,", b"), (2,")
                                 .replace(b"'2026-11-24 00:00:00'",
                                          b"'2026-11-24 00:00:00.123456'")
                                 .replace(b"VALUES (", b"VALUES  ( "))
            elif variant in ("multiline", "multiline-incomplete"):
                value = original.replace(b" VALUES (", b" VALUES\n(").replace(b"),(2,", b"),\n(2,")
                dump.write_bytes(value[:-2] if variant == "multiline-incomplete" else value)
            elif variant == "injected-sql":
                dump.write_bytes(original.replace(b"),(2,", b"),SELECT 1,(2,"))
            elif variant == "oversized-line":
                dump.write_bytes(b"INSERT INTO `dc24h_schema_migrations` VALUES "
                                 + b"X" * (1024 * 1024 + 1) + b"\n")
            else:
                raise ValueError("Unknown SQL variant")
            refreshed = root / "fresh-pair"
            refreshed.mkdir(mode=0o700)
            gate.pair.create_pair(dump, snapshot, refreshed, SHA)
            if variant == "multiline":
                return {"row_count": gate.sql_migration_row_count(dump)}
            if variant == "multiline-incomplete":
                return {"row_count": gate.sql_migration_row_count(dump)}
            report = gate.preflight(dump, snapshot, refreshed, SHA, sql, gateway)
            return {"report": report, "sql_created": sql.exists(),
                    "gateway_created": gateway.exists()}
        if action == "sql-path":
            variant = request["variant"]
            if variant == "symlink":
                path = root / "linked.sql"
                path.symlink_to(dump)
            elif variant == "fifo":
                path = root / "waiting.sql"
                os.mkfifo(path, 0o600)
            elif variant == "world-readable":
                dump.chmod(0o644)
                path = dump
            else:
                raise ValueError("Unknown SQL metadata variant")
            return {"row_count": gate.sql_migration_row_count(path)}
        if action == "changed-after-validation":
            def replacement(_path):
                dump.write_bytes(dump.read_bytes() + b"-- tampered after pair validation\n")
                return 11
            with mock.patch.object(gate, "sql_migration_row_count", side_effect=replacement):
                return gate.preflight(dump, snapshot, pair_dir, SHA, sql, gateway)
        if action == "row-shape":
            secret = b"PersonallyIdentifyingAccountName"
            return {"valid": gate._redacted_row_shape(
                        b"(1,'" + secret + b"','abc',NULL,'applied');"),
                    "invalid": gate._redacted_row_shape(b"garbage" + secret)}
        if action == "cli":
            err = io.StringIO()
            args = ["--mariadb-dump", str(dump), "--private-snapshot", str(snapshot),
                    "--pair-directory", str(pair_dir), "--commit-sha", "b" * 40,
                    "--fresh-sql-destination", str(sql),
                    "--fresh-private-destination", str(gateway), "--ack-isolated"]
            with contextlib.redirect_stderr(err):
                status = gate.main(args)
            return {"exit": status, "path_exposed": str(root) in err.getvalue(),
                    "sql_exposed": "CREATE TABLE" in err.getvalue()}
        raise ValueError("Unknown recovery preflight fixture operation")


OPERATIONS = {"npm": npm, "budget": budget, "fuzz": fuzz,
              "endurance": endurance, "supply": supply, "stage1": stage1,
              "stage2": stage2, "client": client, "buildchain": buildchain,
              "fuzzsmoke": fuzzsmoke, "osprov": osprov, "security": security_envelope,
              "stage09_1": stage09_1, "stage09_3": stage09_3, "release07": release07,
              "stage6": stage6, "migration4": migration4,
              "recoveryauth": recoveryauth, "release09": release09,
              "completion07": completion07, "perfmatrix": perfmatrix,
              "transport08": transport08, "recovery07": recovery07}

# The next migration batch has its own fixture-only module.  C++ keeps the
# individual test cases and expectations; this adapter only routes inputs.
import native_policy_next_fixtures as next_fixtures
OPERATIONS.update({"github_next": next_fixtures.github,
                   "proposal_next": next_fixtures.proposal,
                   "ipv6_next": next_fixtures.ipv6,
                   "pilot_next": next_fixtures.pilot,
                   "performance_next": next_fixtures.performance,
                   "authentication_next": next_fixtures.authentication,
                   "bounded_fault_next": next_fixtures.bounded_fault,
                   "private_next": next_fixtures.private,
                   "artifact_next": next_fixtures.artifact,
                   "ports_next": next_fixtures.ports,
                   "paired_next": next_fixtures.paired,
                   "candidate_next": next_fixtures.candidate,
                   "chaos_next": next_fixtures.chaos,
                   "rotation_next": next_fixtures.rotation,
                   "capture_next": next_fixtures.capture,
                   "fix_next": next_fixtures.fix_pass,
                   "stage3_next": next_fixtures.stage3,
                   "cold_next": next_fixtures.cold_start,
                   "postrollback_next": next_fixtures.postrollback,
                   "deb_next": next_fixtures.deb_package})

try:
    query = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
    result = OPERATIONS[query["mode"]](query)
    print(json.dumps({"ok": True, "result": result}, sort_keys=True, allow_nan=False))
except Exception as failure:
    print(json.dumps({"ok": False, "type": type(failure).__name__,
                      "error": str(failure)}, sort_keys=True))
