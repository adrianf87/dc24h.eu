#!/usr/bin/env python3
"""Disposable fixtures for the next batch of native C++20 regression tests.

This is not a Python test suite.  Functions construct synthetic inputs, call
production validators, and return observations; the C++ caller owns assertions.
No network API, release authorization, or production credentials are used.
"""
import contextlib
import copy
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
from unittest import mock
import xml.etree.ElementTree as ET
import zipfile
import warnings

SHA = "a" * 40
ROOT = Path(__file__).resolve().parents[1]


def observe(action, *args, **kwargs):
    try:
        return {"accepted": True, "value": action(*args, **kwargs)}
    except (Exception, SystemExit) as error:
        return {"accepted": False, "error": type(error).__name__, "reason": str(error)}


def sequence(operation, names):
    return {name: observe(operation, name) for name in names}


def github_records(branch, event, repository):
    import beta08_github_evidence as gate
    data = {f"/branches/{branch}": {"name": branch, "commit": {"sha": SHA}}}
    runs = []
    required = ({**gate.WORKFLOWS, **gate.RC_WORKFLOWS}
                if repository == gate.TWILIGHT_REPO or branch in
                ("beta-0.9.x-stage-full", gate.FIX_BRANCH, "main")
                else gate.WORKFLOWS)
    for index, (workflow, names) in enumerate(required.items(), 1):
        run_id, attempt = 700 + index, 2
        runs.append({"id": run_id, "run_attempt": attempt,
                     "path": f".github/workflows/{workflow}@refs/pull/241/merge",
                     "head_sha": SHA, "head_branch": branch, "event": event,
                     "repository": {"full_name": repository}, "status": "completed",
                     "conclusion": "success"})
        jobs = []
        for name in sorted(names):
            image = next((image for image in gate.IMAGES if name.endswith(image)), "ubuntu-24.04")
            jobs.append({"name": name, "head_sha": SHA, "run_id": run_id,
                         "started_at": "2026-11-24T20:00:00Z",
                         "completed_at": "2026-11-24T20:05:00Z",
                         "status": "completed", "conclusion": "success", "labels": [image]})
        data[f"/actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100"] = {
            "total_count": len(jobs), "jobs": jobs}
        artifacts = [{"id": run_id * 100 + index, "name": name,
                      "digest": "sha256:" + "b" * 64, "expired": False,
                      "size_in_bytes": 100, "created_at": "2026-11-24T20:04:00Z",
                      "workflow_run": {"id": run_id, "head_sha": SHA, "head_branch": branch}}
                     for index, name in enumerate(sorted(gate._expected_artifacts(
                         workflow, run_id, attempt)), 1)]
        data[f"/actions/runs/{run_id}/artifacts?per_page=100"] = {
            "total_count": len(artifacts), "artifacts": artifacts}
    data[f"/actions/runs?head_sha={SHA}&per_page=100"] = {
        "total_count": len(runs), "workflow_runs": runs}
    return data


def github(request):
    import beta08_github_evidence as gate
    kind = request["case"]
    branch, event, repository = gate.BRANCH, "pull_request", gate.REPO
    if kind == "pr":
        branch, repository = gate.TWILIGHT_BRANCH, gate.TWILIGHT_REPO
    elif kind == "main":
        branch, event, repository = "main", "push", gate.TWILIGHT_REPO
    elif kind == "fix":
        branch, event = gate.FIX_BRANCH, "push"
    data = github_records(branch, event, repository)
    def evaluate(records=data, **overrides):
        return gate.evaluate(lambda key: records[key], overrides.get("sha", SHA),
                             branch=overrides.get("branch", branch),
                             event=overrides.get("event", event),
                             repository=overrides.get("repository", repository))
    if kind in ("pr", "main", "fix", "complete"):
        report = evaluate()
        if kind == "complete":
            return report
        if kind == "pr":
            cases = {}
            for key, value in (("wrong_repo", {"repository": "someone/unreviewed-repo"}),
                               ("wrong_branch", {"branch": "main"}),
                               ("traversal", {"branch": "fix/../wrong"}),
                               ("wrong_sha", {"sha": "b" * 40})):
                cases[key] = observe(evaluate, **value)
            foreign = copy.deepcopy(data)
            foreign[f"/actions/runs?head_sha={SHA}&per_page=100"]["workflow_runs"][0]["repository"]["full_name"] = gate.REPO
            cases["foreign_run"] = observe(evaluate, foreign)
            stale = copy.deepcopy(data)
            stale[f"/branches/{branch}"]["commit"]["sha"] = "c" * 40
            cases["stale_branch"] = observe(evaluate, stale)
            cases["old_repo"] = observe(evaluate, github_records(branch, event, gate.REPO))
            return {"report": report, "checks": cases, "required": len(gate.WORKFLOWS) + len(gate.RC_WORKFLOWS)}
        if kind == "main":
            return {"report": report, "wrong_event": observe(evaluate, event="pull_request")}
        data["/actions/runs/705/attempts/2/jobs?per_page=100"]["jobs"][0]["conclusion"] = "skipped"
        return {"report": report, "skipped_job": observe(evaluate),
                "wrong_event": observe(evaluate,
                                       github_records(branch, "pull_request", repository))}
    if kind == "damages":
        def damage(name):
            records = copy.deepcopy(data)
            runs = records[f"/actions/runs?head_sha={SHA}&per_page=100"]
            if name == "pending": runs["workflow_runs"][0]["status"] = "in_progress"
            elif name == "missing_job":
                jobs = records["/actions/runs/701/attempts/2/jobs?per_page=100"]
                jobs["jobs"].pop(); jobs["total_count"] -= 1
            elif name == "wrong_attempt":
                records["/actions/runs/701/artifacts?per_page=100"]["artifacts"][0]["name"] += "-1"
            elif name == "no_digest":
                records["/actions/runs/701/artifacts?per_page=100"]["artifacts"][0]["digest"] = None
            elif name == "wrong_head":
                records["/actions/runs/702/attempts/2/jobs?per_page=100"]["jobs"][0]["head_sha"] = "c" * 40
            elif name == "self_hosted":
                records["/actions/runs/703/attempts/2/jobs?per_page=100"]["jobs"][0]["labels"] = ["self-hosted"]
            elif name == "incomplete_page": runs["total_count"] += 1
            elif name == "stale_branch": records[f"/branches/{gate.BRANCH}"]["commit"]["sha"] = "c" * 40
            elif name == "wrong_artifact_branch":
                records["/actions/runs/701/artifacts?per_page=100"]["artifacts"][0]["workflow_run"]["head_branch"] = "main"
            elif name == "old_attempt_artifact":
                records["/actions/runs/701/artifacts?per_page=100"]["artifacts"][0]["created_at"] = "2026-11-23T20:04:00Z"
            elif name == "duplicate_artifact_id":
                artifacts = records["/actions/runs/701/artifacts?per_page=100"]["artifacts"]
                artifacts[1]["id"] = artifacts[0]["id"]
            return evaluate(records)
        names = ("pending", "missing_job", "wrong_attempt", "no_digest", "wrong_head",
                 "self_hosted", "incomplete_page", "stale_branch", "wrong_artifact_branch",
                 "old_attempt_artifact", "duplicate_artifact_id")
        return sequence(damage, names)
    if kind == "advancing":
        reads = 0
        def get(key):
            nonlocal reads
            if key == f"/branches/{gate.BRANCH}":
                reads += 1
                if reads == 2:
                    return {"name": gate.BRANCH, "commit": {"sha": "c" * 40}}
            return data[key]
        return observe(gate.evaluate, get, SHA)
    if kind == "latest_failed":
        runs = data[f"/actions/runs?head_sha={SHA}&per_page=100"]
        latest = copy.deepcopy(runs["workflow_runs"][0])
        latest.update(id=901, status="completed", conclusion="failure")
        runs["workflow_runs"].append(latest); runs["total_count"] += 1
        return observe(evaluate)
    raise ValueError(f"Unknown github fixture {kind}")


def proposal_data():
    return {"mfa.json": b'{"schema":1,"accounts":{"7":"' + b"A" * 32 + b'"}}\n',
            "replay.jsonl": b'{"actor":"7","step":4}\n',
            "audit.jsonl": b'{"synthetic":"hash-chain-placeholder"}\n',
            "passkeys.json": b'{"schema":1,"credentials":[{"counter":4}]}\n',
            "rate-limits.json": b'{"schema":1,"buckets":[{"count":4}]}\n'}


def proposal(request):
    from native_evidence_bridge import evaluate
    files = proposal_data(); key = b"K" * 32; pair = "a" * 64
    def invoke(action, content, secret, **fields):
        return evaluate(ROOT, "proposal", {"action": action,
            "files": {name: raw.hex() for name, raw in content.items()},
            "key": secret.hex(), "pair_sha256": fields.pop("pair", pair), **fields})
    def propose(content, secret, generation, pair_hash, previous="0" * 64):
        return invoke("propose", content, secret, generation=generation,
                      pair=pair_hash, previous_mac=previous)
    manifest = propose(files, key, 5, pair)
    pin = {"generation": 5, "mac": manifest["mac"]}
    kind = request["case"]
    def inspect(m=manifest, fs=files, k=key, p=pin, token=pair):
        return invoke("inspect", fs, k, candidate=m, checkpoint=p, pair=token)
    def successor(m, fs, k, p, token):
        return invoke("successor", fs, k, candidate=m, checkpoint=p, pair=token)
    if kind == "matched":
        return {"report": inspect(), "stores": sorted(manifest["stores"]),
                "secret_exposed": "AAAA" in json.dumps(manifest)}
    if kind == "tampering":
        variants = (("mfa", "mfa.json", b"A" * 32, b"B" * 32),
                    ("replay", "replay.jsonl", b'"step":4', b'"step":1'),
                    ("passkeys", "passkeys.json", b'"counter":4', b'"counter":0'),
                    ("rate", "rate-limits.json", b'"count":4', b'"count":1'),
                    ("audit", "audit.jsonl", b"placeholder", b"PLACEHOLDER"))
        return {name: {"same_length": len(files[path]) == len(files[path].replace(a, b)),
                       "result": observe(inspect, fs={**files, path: files[path].replace(a, b)})}
                for name, path, a, b in variants}
    if kind == "missing":
        outcomes = {name: observe(inspect, fs={k: v for k, v in files.items() if k != name})
                    for name in files}
        outcomes["other_pair"] = observe(inspect, token="b" * 64)
        return outcomes
    if kind == "wrong_key":
        wrong = copy.deepcopy(manifest); wrong["mac"] = "0" * 64
        return {"wrong": observe(inspect, k=b"W" * 32),
                "lost": observe(inspect, k=b""),
                "forged": observe(inspect, m=wrong),
                "no_owner_pin": observe(inspect, p=None)}
    if kind == "replay":
        newer = propose(files, key, 6, pair, manifest["mac"])
        new_pin = {"generation": 6, "mac": newer["mac"]}
        return {"successor": observe(successor, newer, files, key, pin, pair),
                "rollback": observe(inspect, p=new_pin),
                "nonmonotonic": observe(successor, manifest, files, key, new_pin, pair),
                "reused_pin": observe(successor,
                                      propose(files, key, 7, pair, manifest["mac"]),
                                      files, key, pin, pair)}
    if kind == "manifest":
        changed = copy.deepcopy(manifest); changed["generation"] = 6
        extra = copy.deepcopy(manifest); extra["unenforced_backup"] = True
        return {"generation": observe(inspect, m=changed),
                "extra": observe(inspect, m=extra)}
    raise ValueError(kind)


def ipv6(request):
    import ipv6_loopback_support as policy
    kind = request["case"]
    if kind in ("dual", "ipv4", "strict"):
        err = io.StringIO()
        with mock.patch.object(policy, "ipv6_loopback_available", return_value=(kind == "dual")):
            with mock.patch.dict(os.environ, {"DC24H_REQUIRE_IPV6_LOOPBACK": "1" if kind == "strict" else "0"}):
                with contextlib.redirect_stderr(err):
                    outcome = observe(policy.local_ip_families)
        return {"outcome": outcome, "stderr": err.getvalue()}
    if kind == "no_socket":
        with mock.patch.object(policy.socket, "has_ipv6", False):
            return observe(policy.ipv6_loopback_available)
    if kind in ("expected_bind", "unexpected_bind"):
        with mock.patch.object(policy.socket, "socket") as factory:
            error = errno.EADDRNOTAVAIL if kind == "expected_bind" else errno.EPERM
            factory.return_value.__enter__.return_value.bind.side_effect = OSError(error, "fixture bind failure")
            return observe(policy.ipv6_loopback_available)
    raise ValueError(kind)


def pilot(request):
    from native_evidence_bridge import evaluate
    class PilotCheckError(ValueError):
        """Fixture-compatible name for native read-only boundary refusals."""
    kind = request["case"]
    routes = evaluate(ROOT, "pilot", {"action": "routes"})
    def execute(statuses=None, headers=None):
        seen = []
        default = {"/remote.html": 200, "/remote/v1/session": 401,
                   "/remote/v1/summary": 401, "/admin-api": 403, "/index.html": 403}
        for path in routes:
            seen.append(path)
            fields = headers if headers is not None else {
                "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
                **({"Content-Type": "text/html; charset=utf-8"} if path == "/remote.html" else {})}
            raw = f"HTTP/1.1 {(statuses or default)[path]} OK\r\n" + "".join(
                f"{name}: {value}\r\n" for name, value in fields.items())
            try:
                evaluate(ROOT, "pilot", {"path": path, "response": raw})
            except ValueError as error:
                raise PilotCheckError(str(error)) from error
        return seen
    if kind == "fixed":
        result = observe(lambda: len(execute()))
        return {"result": result, "observed": routes, "expected": routes}
    if kind == "redirects":
        def mutate(pair):
            path, status = pair
            statuses = {"/remote.html": 200, "/remote/v1/session": 401,
                        "/remote/v1/summary": 401, "/admin-api": 403, "/index.html": 403}
            statuses[path] = status
            return execute(statuses=statuses)
        return {path: observe(mutate, (path, status)) for path, status in
                (("/remote/v1/session", 302), ("/admin-api", 200),
                 ("/remote/v1/summary", 200))}
    if kind == "headers":
        return sequence(lambda name: execute(headers={
            "Cache-Control": "private" if name == "private" else "no-store",
            **({"X-Content-Type-Options": "nosniff"} if name == "private" else {})}),
            ("private", "missing_nosniff"))
    if kind == "mime":
        def apply(value):
            return execute(headers={"Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff", "Content-Type": value})
        return sequence(apply, ("application/json", "text/html-malformed", "", "text/plain"))
    if kind == "tls":
        from native_cpp_gate_bridge import executable
        tool = executable(ROOT, "remote_pilot_check")
        result = subprocess.run([str(tool), "--ca-file", "/nonexistent/dc24h-test-ca.pem"],
                                capture_output=True, timeout=10)
        source = (ROOT / "scripts/remote_pilot_check.cpp").read_text()
        return {"exit": result.returncode,
                "default_trust": "SSL_CTX_load_verify_locations" in source and "SSL_set1_host" in source,
                "disabled_verify": "SSL_VERIFY_NONE" in source,
                "remote_bind": "https://0.0.0.0" in source}
    raise ValueError(kind)


def performance(request):
    import stage4_perf_probe as probe
    kind = request["case"]
    if kind == "adc":
        class Channel:
            def __init__(self, fragments): self.fragments = iter(fragments)
            def settimeout(self, unused): pass
            def recv(self, unused): return next(self.fragments, b"")
        variants = {
            "complete": [b"IS", b"UP ADBASE ADTIGR\nISID AAAB\n"],
            "rejected": [b"ISTA 240 Rejected\n"],
            "unsupported": [b"ISUP ADNONSENSE\n"],
            "incomplete": [b"ISUP ADBASE"],
            "empty": [b""],
            "oversized": [b"ISUP ADBASE " * 200],
        }
        return {name: probe.adc_greeting(Channel(parts), 2) for name, parts in variants.items()}
    if kind == "http":
        class Response:
            status = 200
            def __init__(self, content_type, body):
                self.content_type, self.body = content_type, body
            def getheader(self, unused, default=None): return self.content_type
            def read(self, limit): return self.body[:limit]
        valid = Response("application/json; charset=utf-8",
                         b'{"schema":1,"mode":"read-only","server":{"version":"beta-0.4.16","running":true}}')
        invalid = [Response("text/html", b"<html>Unauthorized</html>"),
                   Response("application/json", b'{"error":"unavailable"}'),
                   Response("application/json", b'{"schema":1,"mode":"read-only"}'),
                   Response("application/json", b'{"schema":1,"mode":"read-only","server":{}}'),
                   Response("application/json", b'{"schema":1,"mode":"read-only","server":{"version":"beta-0.4.16","running":false}}'),
                   Response("application/json", b"not JSON"),
                   Response("application/json-attacker", valid.body)]
        responses = []
        for response in invalid:
            with mock.patch.object(probe.http.client, "HTTPSConnection") as connection:
                connection.return_value.getresponse.return_value = response
                responses.append(observe(probe.probe, "api", 8443, 2, object(),
                                         "dc24h_remote=" + "a" * 64))
        html = Response("text/html; charset=utf-8", b"<!doctype html><html></html>")
        return {"valid_api": observe(probe.valid_http_response, "api", valid, valid.body),
                "invalid": responses,
                "valid_html": observe(probe.valid_http_response, "webadmin", html, html.body),
                "invalid_html": observe(probe.valid_http_response, "webadmin", valid, valid.body)}
    if kind == "summary":
        a = probe.summarize("api", [(True, 10., "ok"), (True, 20., "ok"),
                                    (False, 30., "tls_failure")], 2., 2, 1, 120, 130)
        b = probe.summarize("adc", [(True, 10., "ok")], 2., 1, 1, 100, 130, 1., 1.5)
        return {"api": a, "percentile_empty": probe.percentile([], .95), "adc": b}
    if kind == "arguments":
        unsafe = [["--profile", "adc", "--port", "411"],
                  ["--profile", "adc", "--port", "411", "--ack-isolated", "--rate", "21"],
                  ["--profile", "adc", "--port", "411", "--ack-isolated", "--requests", "1001"],
                  ["--profile", "adc", "--port", "411", "--ack-isolated", "--concurrency", "9"],
                  ["--profile", "webadmin", "--port", "8443", "--ack-isolated"],
                  ["--profile", "api", "--port", "8443", "--ack-isolated", "--ca-file", "ca.pem"]]
        def invoke(args):
            with contextlib.redirect_stderr(io.StringIO()):
                return probe.arguments(args).profile
        return {"unsafe": [observe(invoke, args) for args in unsafe],
                "safe": observe(invoke, ["--profile", "adc", "--port", "411", "--ack-isolated"])}
    if kind == "cookie":
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cookie"; cookie = "dc24h_remote=" + "a" * 64
            path.write_text(cookie + "\n", encoding="ascii"); path.chmod(0o600)
            valid = observe(probe.private_cookie, str(path))
            path.chmod(0o644); public = observe(probe.private_cookie, str(path))
            path.chmod(0o600)
            link = Path(directory) / "link"; link.symlink_to(path)
            linked = observe(probe.private_cookie, str(link))
            path.write_text("dc24h_remote=" + "Z" * 64, encoding="ascii")
            invalid = observe(probe.private_cookie, str(path))
            path.unlink(); os.mkfifo(path, 0o600)
            fifo = observe(probe.private_cookie, str(path))
            return {"valid": valid, "public": public, "symlink": linked,
                    "bad_token": invalid, "fifo": fifo}
    raise ValueError(kind)


def authentication(request):
    record = {"schema": 1, "source_sha": "b" * 40, "os_image": "ubuntu-22.04",
              "evidence": "real-account-admin-node-apache-authenticated-totp",
              "maintenance_mode": True, "hub_readonly_boundary_verified": True,
              "requests": 24, "success": 24, "failure": 0, "concurrency": 2,
              "request_spacing_ms": 1100, "batch_spacing_ms": 2200,
              "elapsed_seconds": 3.2, "successful_requests_per_second": 7.5,
              "p50_ms": 10, "p95_ms": 25, "p99_ms": 35, "max_ms": 35, "max_ci_p99_ms": 2000,
              "rss_before_kib": {"account_admin": 9000, "gateway": 20000, "apache": 6000},
              "rss_after_kib": {"account_admin": 9001, "gateway": 20200, "apache": 6000},
              "cpu_mean_percent_one_core": 12.5, "synthetic_credentials_only": True,
              "passkey_browser_flow_exercised": False, "capacity_claim": False,
              "production_sla_claim": False}
    def validate(value):
        binary = os.environ.get("DC24H_BETA06_AUTH_GATE")
        if not binary:
            raise RuntimeError("Missing compiled C++ beta06_auth_gate executable")
        with tempfile.TemporaryDirectory() as directory:
            report, output = Path(directory) / "report.json", Path(directory) / "output.json"
            report.write_text(json.dumps(value), encoding="utf-8")
            completed = subprocess.run(
                [binary, "--report", str(report), "--sha", "b" * 40,
                 "--os-image", "ubuntu-22.04", "--output", str(output)],
                text=True, capture_output=True, timeout=10, check=False)
            if completed.returncode:
                raise ValueError(completed.stderr.strip() or "C++ authenticated CI gate failed")
            return json.loads(output.read_text(encoding="utf-8"))
    kind = request["case"]
    if kind == "honest": return validate(record)
    mutations = ({"source_sha": "c" * 40}, {"os_image": "ubuntu-24.04"},
                 {"evidence": "synthetic-upstream-only"}, {"capacity_claim": True},
                 {"passkey_browser_flow_exercised": True}) if kind == "provenance" else (
                 {"requests": 12}, {"concurrency": 4}, {"request_spacing_ms": 0},
                 {"batch_spacing_ms": 100}, {"success": 23}, {"failure": 1},
                 {"successful_requests_per_second": 700}, {"p50_ms": 90},
                 {"p99_ms": 2100}, {"p99_ms": float("nan")},
                 {"cpu_mean_percent_one_core": None},
                 {"rss_after_kib": {"account_admin": 4, "gateway": 5}},
                 {"rss_before_kib": {"account_admin": 0, "gateway": 1, "apache": 1}},
                 {"maintenance_mode": False}, {"hub_readonly_boundary_verified": False})
    return [observe(validate, {**record, **mutation}) for mutation in mutations]


def bounded_fault(request):
    from native_evidence_bridge import evaluate
    cases = ("adc.login.process", "adc.close.process", "transfers.protocol.process",
             "adcs.tls_security.process", "systemd.sandbox")
    def make_xml(path, missing=None, failed=None, duration="3.14"):
        root = ET.Element("testsuite")
        for name in cases:
            if name == missing: continue
            item = ET.SubElement(root, "testcase", name=name, time=duration)
            if name == failed: ET.SubElement(item, "skipped")
        ET.ElementTree(root).write(path)
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "results.xml"
        def verify(path, sha, image):
            return evaluate(ROOT, "bounded_fault", {"xml": path.read_text(),
                "sha": sha, "image": image})
        if request["case"] == "valid":
            make_xml(path)
            return verify(path, SHA, "ubuntu-24.04")
        checks = {}
        for name in ("missing", "skipped", "too_long", "wrong_os"):
            make_xml(path, missing=cases[0] if name == "missing" else None,
                     failed=cases[2] if name == "skipped" else None,
                     duration="241" if name == "too_long" else "3.14")
            checks[name] = observe(verify, path, SHA,
                                   "debian-13" if name == "wrong_os" else "ubuntu-24.04")
        return checks


def private_fixture(root):
    original = root / "private"; original.mkdir(mode=0o700)
    event, at, previous = "login_ok", "2026-11-23T01:02:03.000Z", "0" * 64
    digest = hashlib.sha256(json.dumps([1, 1, previous, event, at],
                                     separators=(",", ":")).encode()).hexdigest()
    data = {
        "mfa.json": json.dumps({"schema": 1, "accounts": {"7": "A" * 32}}) + "\n",
        "replay.jsonl": "",
        "audit.jsonl": json.dumps({"schema": 1, "sequence": 1, "previous": previous,
                                   "event": event, "at": at, "digest": digest},
                                  separators=(",", ":")) + "\n",
        "passkeys.json": json.dumps({"schema": 1, "rpID": "localhost", "users": [], "credentials": []}) + "\n",
        "rate-limits.json": json.dumps({"schema": 1, "buckets": []}) + "\n",
    }
    for name, content in data.items():
        target = original / name
        target.write_text(content, encoding="utf-8"); target.chmod(0o600)
    return original


def private_passkey(counter=2, transports=None):
    handle = "a" * 42 + "Y"
    return {"schema": 1, "rpID": "localhost", "users": [
        {"actor": "7", "handle": handle, "epoch": 1}], "credentials": [
        {"actor": "7", "id": "c" * 32, "userHandle": handle,
         "publicKey": "b" * 60, "counter": counter,
         "deviceType": "multiDevice", "backedUp": True,
         "transports": transports if transports is not None else ["internal", "hybrid"],
         "name": "Laptop key", "createdAt": 1000,
         "lastUsedAt": 2000 if counter == 2 else None, "revokedAt": None}]}


def private(request):
    import stage4_private_recovery_drill as gate
    kind = request["case"]
    with tempfile.TemporaryDirectory(prefix="dc24h-next-private-") as directory:
        root = Path(directory); source = private_fixture(root)
        backup, restored = root / "backup", root / "restored"
        def snapshot(dst=backup): return gate.snapshot(str(source), str(dst))
        def verify(): return gate.verify(str(backup))
        def restore(dst=restored): return gate.restore_to_fresh_directory(str(backup), str(dst))
        if kind == "nested":
            nested_backup = source / "nested-backup"
            bad_snapshot = observe(snapshot, nested_backup)
            first_present = nested_backup.exists()
            good_snapshot = observe(snapshot)
            nested_restore = backup / "nested-restore"
            bad_restore = observe(restore, nested_restore)
            return {"nested_backup": bad_snapshot, "nested_backup_created": first_present,
                    "snapshot": good_snapshot, "nested_restore": bad_restore,
                    "nested_restore_created": nested_restore.exists(), "verify": observe(verify)}
        if kind == "time":
            snapshot(); path = backup / "manifest.json"
            manifest = json.loads(path.read_text())
            def tamper(value):
                manifest["created_utc"] = value
                path.write_text(json.dumps(manifest) + "\n")
                return verify()
            return sequence(tamper, ("not-a-date", "2030-02-30T01:02:03+00:00",
                                     "2026-11-23T01:02:03+05:00"))
        if kind == "roundtrip":
            counts = [snapshot(), verify(), restore()]
            records = {}
            for name in gate.FILES:
                records[name] = {"same": (source / name).read_bytes() == (restored / name).read_bytes(),
                                 "restored_mode": (restored / name).stat().st_mode & 0o777,
                                 "backup_mode": (backup / name).stat().st_mode & 0o777}
            return {"counts": counts, "files": records,
                    "manifest_on_restored": (restored / "manifest.json").exists(),
                    "manifest_mode": (backup / "manifest.json").stat().st_mode & 0o777,
                    "restored_mode": restored.stat().st_mode & 0o777,
                    "overwrite": observe(restore)}
        if kind == "corruption":
            (source / "replay.jsonl").write_bytes(b'{"actor":"7"')
            malformed = observe(snapshot, root / "no-backup")
            no_partial = not (root / "no-backup").exists()
            (source / "replay.jsonl").write_bytes(b"")
            snapshot(); audit = backup / "audit.jsonl"
            original = audit.read_bytes()
            audit.write_bytes(original.replace(b"login_ok", b"logout__"))
            altered = observe(verify)
            source_preserved = (source / "audit.jsonl").read_bytes() == original
            (source / "mfa.json").unlink()
            (source / "mfa.json").symlink_to(source / "passkeys.json")
            symlink = observe(snapshot, root / "invalid")
            (source / "mfa.json").unlink(); os.mkfifo(source / "mfa.json", 0o600)
            fifo = observe(snapshot, root / "invalid-fifo")
            return {"malformed": malformed, "no_partial": no_partial, "altered": altered,
                    "source_preserved": source_preserved, "symlink": symlink, "fifo": fifo}
        if kind == "actor_range":
            actor = "9223372036854775808"; mfa = source / "mfa.json"
            mfa.write_text(json.dumps({"schema": 1, "accounts": {actor: "A" * 32}}) + "\n")
            invalid_mfa = observe(snapshot, root / "invalid-mfa")
            mfa.write_text(json.dumps({"schema": 1, "accounts": {"7": "A" * 32}}) + "\n")
            (source / "replay.jsonl").write_text(json.dumps({"actor": actor, "step": 1}) + "\n")
            invalid_replay = observe(snapshot, root / "invalid-replay")
            return {"mfa": invalid_mfa, "replay": invalid_replay,
                    "no_output": not (root / "invalid-mfa").exists() and not (root / "invalid-replay").exists()}
        if kind == "ancestor_symlink":
            link = root / "indirect"; link.symlink_to(root, target_is_directory=True)
            ancestor = link / source.name
            return {"verify": observe(gate.verify, str(ancestor)),
                    "snapshot": observe(gate.snapshot, str(ancestor), str(backup)),
                    "created": backup.exists()}
        if kind == "inplace_read":
            import stat
            original_read, original_fstat = gate.os.read, gate.os.fstat
            frozen = (source / "mfa.json").stat(); changed = False
            def fstat(fd):
                value = original_fstat(fd)
                return frozen if stat.S_ISREG(value.st_mode) else value
            def read(fd, size):
                nonlocal changed
                content = original_read(fd, size)
                if not changed:
                    changed = True
                    target = source / "mfa.json"
                    target.write_bytes(target.read_bytes().replace(b"A" * 32, b"B" * 32))
                return content
            with mock.patch.object(gate.os, "fstat", side_effect=fstat):
                with mock.patch.object(gate.os, "read", side_effect=read):
                    return observe(gate.read_private, source, "mfa.json", gate.FILES["mfa.json"])
        if kind == "cli_ack":
            with contextlib.redirect_stderr(io.StringIO()):
                missing_ack = observe(gate.main, ["snapshot", "--source", str(source),
                                                      "--destination", str(backup)])
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                status = observe(gate.main, ["snapshot", "--source", str(source),
                                                 "--destination", str(backup),
                                                 "--ack-stopped", "--ack-isolated"])
            return {"missing_ack": missing_ack, "status": status,
                    "report": json.loads(output.getvalue()),
                    "secret_exposed": "AAAAAAAA" in output.getvalue(),
                    "path_exposed": str(root) in output.getvalue()}
        if kind in ("snapshot_race", "restore_race"):
            is_snapshot = kind == "snapshot_race"
            if not is_snapshot: snapshot()
            directory_target = source if is_snapshot else backup
            original = gate.read_private; seen = 0
            def changed(folder, name, maximum, allow_empty=False):
                nonlocal seen
                content = original(folder, name, maximum, allow_empty)
                if name == "mfa.json" and folder == directory_target:
                    seen += 1
                    if seen == 2:
                        content[:] = content.replace(b"A" * 32, b"B" * 32)
                return content
            with mock.patch.object(gate, "read_private", side_effect=changed):
                outcome = observe(snapshot if is_snapshot else restore)
            return {"outcome": outcome, "partial_created": (backup if is_snapshot else restored).exists()}
        if kind == "restored_byte_check":
            snapshot(); original = gate.write_private
            def corrupt(folder, name, data):
                if name == "mfa.json" and folder == restored:
                    data = data.replace(b"A" * 32, b"B" * 32)
                return original(folder, name, data)
            with mock.patch.object(gate, "write_private", side_effect=corrupt):
                outcome = observe(restore)
            return {"outcome": outcome, "partial_created": restored.exists()}
        if kind in ("mid_copy", "unsafe_partial_snapshot", "unsafe_partial_restore"):
            is_restore = kind == "unsafe_partial_restore"
            if is_restore: snapshot()
            destination = restored if is_restore else backup
            original = gate.write_private
            def interrupted(folder, name, data):
                if folder == destination and name == "passkeys.json":
                    if kind != "mid_copy": destination.chmod(0o755)
                    raise OSError("simulated restore disk outage" if is_restore else
                                  "simulated isolated disk outage" if kind == "mid_copy" else
                                  "simulated interrupted storage")
                return original(folder, name, data)
            with mock.patch.object(gate, "write_private", side_effect=interrupted):
                outcome = observe(restore if is_restore else snapshot)
            exists = destination.is_dir()
            if exists and kind != "mid_copy": destination.chmod(0o700)
            return {"outcome": outcome, "partial_exists": exists,
                    "source_intact": set(item.name for item in source.iterdir()) == set(gate.FILES),
                    "retry": observe(snapshot) if kind == "mid_copy" else None}
        if kind == "invalid_store":
            malformed = (
                ("mfa.json", {"schema": 1, "accounts": {"7": "A" * 32, "8": "A" * 32}}),
                ("replay.jsonl", '{"actor":"7","step":1,"nonce":"bad"}\n'),
                ("passkeys.json", {"schema": 1, "rpID": "localhost", "users": [],
                                   "credentials": [{"actor": "7"}]}),
                ("rate-limits.json", {"schema": 1, "buckets": [
                    {"key": "a" * 64, "count": 1, "starts": 1},
                    {"key": "a" * 64, "count": 2, "starts": 2}]})
            )
            checks = {}
            for name, content in malformed:
                target = source / name; original = target.read_bytes()
                target.write_text(content if isinstance(content, str) else json.dumps(content))
                dest = root / ("invalid-" + name)
                checks[name] = {"result": observe(snapshot, dest), "partial": dest.exists()}
                target.write_bytes(original)
            event, at, prev = "unlisted_event", "2026-11-23T01:02:03.000Z", "0" * 64
            digest = hashlib.sha256(json.dumps([1, 1, prev, event, at],
                                         separators=(",", ":")).encode()).hexdigest()
            (source / "audit.jsonl").write_text(json.dumps({"schema": 1, "sequence": 1,
                "previous": prev, "event": event, "at": at, "digest": digest}) + "\n")
            checks["audit.jsonl"] = {"result": observe(snapshot, root / "invalid-audit"),
                                     "partial": (root / "invalid-audit").exists()}
            return checks
        if kind == "valid_passkey":
            (source / "passkeys.json").write_text(json.dumps(private_passkey()) + "\n")
            count1 = snapshot(); count2 = restore()
            return {"snapshot": count1, "restore": count2,
                    "same": (source / "passkeys.json").read_bytes() ==
                            (restored / "passkeys.json").read_bytes()}
        if kind == "bad_passkey":
            original = private_passkey(counter=1, transports=["internal"])
            checks = {"baseline_valid": gate.valid_passkeys(original)}
            for mutation in ("id", "publicKey", "handle", "transports"):
                candidate = copy.deepcopy(original)
                if mutation == "handle":
                    candidate["users"][0]["handle"] = "A" * 42 + "B"
                    candidate["credentials"][0]["userHandle"] = "A" * 42 + "B"
                elif mutation == "transports":
                    candidate["credentials"][0]["transports"] = ["internal", "internal"]
                else:
                    candidate["credentials"][0][mutation] = "A" * 42 + "B"
                (source / "passkeys.json").write_text(json.dumps(candidate) + "\n")
                destination = root / ("invalid-" + mutation)
                checks[mutation] = {"result": observe(snapshot, destination),
                                    "partial": destination.exists()}
            return checks
        raise ValueError(kind)


def archive_bytes(files, symlink=None):
    import stat
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as writer:
        for name, record in files.items():
            payload = json.dumps(record).encode() if isinstance(record, dict) else record
            if name == symlink:
                info = zipfile.ZipInfo(name)
                info.external_attr = (stat.S_IFLNK | 0o777) << 16
                writer.writestr(info, payload)
            else:
                writer.writestr(name, payload)
    return output.getvalue()


def artifact_safe_report(name):
    import beta09_artifact_evidence as gate
    report = {"schema": 1, "source_sha": SHA, "redacted": True}
    if name == "beta09-os-provenance.json":
        report.update(runner_environment="github-hosted", fully_reproducible_os_build=False,
                      apt_repository_snapshot_immutable=False,
                      selected_public_apt_versions={name: "1.0" for name in gate.host.REQUIRED_APT},
                      apt_full_installed_inventory_sha256="c" * 64, npm_lock_sha256="d" * 64)
    if name == "beta08-build-chain-audit.json":
        report.update(runtime_and_build_chain_audited=True, scope_enforced_by_invoking_npm=True,
                      unreviewed_high_or_critical=0, dependency_exceptions=[],
                      raw_advisories_exported=False)
    if name == "beta09-security-envelope.json":
        profiles = {profile: {"windows": 3, "samples": 3 * policy["requests"],
                              "failed_requests": 0, "ci_regression_envelope_passed": True,
                              "max_observed_p99_ms": 12., "min_success_rps": 8.,
                              "max_cpu_percent_one_core": 10., "rss_growth_kib": 1024.}
                    for profile, policy in gate.perf.POLICY.items()}
        report.update(profiles=profiles, within_profile_regression_envelope_passed=True,
                      all_required_faults_bounded=True,
                      across_protocol_capacity_equivalence=False,
                      production_sla_or_capacity_approved=False)
    if name == "beta09-fuzz-envelope.json":
        report.update(both_required_fuzz_checks_passed=True,
                      distinct_fuzzer_profiles=["adc_parser", "adc_fragments"],
                      required_runs=2048, observed_runs=2048, sanitizer_findings=0,
                      raw_inputs_exported=False)
    if name == "tsan-provenance.json":
        report.update(result="passed", suite="beta08-tsan", tests=8)
    if name == "beta09-stage3-gate.json":
        report.update(beta_0_9_9_old_installed_cpp_auth_browser_verified=True,
                      beta_0_9_10_private_dirfd_regressions_required_in_unit_job=True,
                      beta_0_9_11_hmac_six_component_recovery_verified=True,
                      beta_0_9_12_actual_systemd_cpp_and_node_ci_verified=True,
                      production_deployment_or_rollback_proven=False)
    if name == "beta09-systemd-node.json":
        report.update(compiled_node_production_only_dependencies=True,
                      actual_systemd_start_restart_stop=True,
                      unprivileged_systemd_service=True, loopback_only_listener=True,
                      private_owner_only_five_file_state=True,
                      hardened_systemd_unit_properties=True, production_service_changed=False)
    return report


def artifact_fixture(mode="pr"):
    import beta09_artifact_evidence as gate
    branch = (gate.BRANCH if mode == "pr" else gate.FIX_BRANCH if mode == "fix-pass"
              else gate.TWILIGHT_BRANCH if mode == "twilight-pr" else "main")
    repo = gate.prior.TWILIGHT_REPO if mode == "twilight-pr" else gate.prior.REPO
    event = "pull_request" if mode in ("pr", "twilight-pr") else "push"
    data = github_records(branch, event, repo)
    number = 17 if mode == "twilight-pr" else gate.PR
    data[f"/pulls/{number}"] = {
        "state": "open", "head": {"ref": branch, "sha": SHA, "repo": {"full_name": repo}},
        "base": {"ref": "main", "repo": {"full_name": repo}}}
    archives = {}
    runs = data[f"/actions/runs?head_sha={SHA}&per_page=100"]["workflow_runs"]
    for run in runs:
        run["head_branch"] = branch; run["event"] = event
        artifacts = data[f"/actions/runs/{run['id']}/artifacts?per_page=100"]["artifacts"]
        for artifact in artifacts:
            artifact["workflow_run"]["head_branch"] = branch
            _allowed, mandatory = gate._file_policy(artifact["name"])
            archive = archive_bytes({name: artifact_safe_report(name) for name in mandatory})
            artifact["digest"] = "sha256:" + hashlib.sha256(archive).hexdigest()
            artifact["size_in_bytes"] = len(archive)
            archives[artifact["id"]] = archive
    return data, archives


def artifact(request):
    import beta09_artifact_evidence as gate
    from native_evidence_bridge import evaluate as native_evaluate
    kind = request["case"]
    def evaluate(mode="pr", records=None, archives=None, **kwargs):
        if records is None: records, archives = artifact_fixture(mode)
        return gate.evaluate(lambda path: records[path], lambda identifier: archives[identifier],
                             SHA, mode, **kwargs)
    if kind == "preflight":
        current = native_evaluate(ROOT, "stage6", {"root": str(ROOT), "sha": SHA,
            "image": "ubuntu-22.04"})
        legacy = {**current, "stage": "twilight-stage-vi-static-preflight",
                  "active_display_files_checked": 12, "github_workflows_checked": 5}
        checks = {}
        for name, report, other in (("dc24h-rebrand-preflight.json", current, legacy),
                                    ("twilight-stage6-preflight.json", legacy, current)):
            checks[name] = {"baseline": observe(gate._report_semantics, name, report)}
            for field, value in (("stage", other["stage"]),
                                 ("active_display_files_checked", other["active_display_files_checked"]),
                                 ("github_workflows_checked", other["github_workflows_checked"]),
                                 ("status", "GO"), ("owner_release_acceptance_recorded", True),
                                 ("complete_final_sha_github_ci_verified", True),
                                 ("passkey_origin_rpid_guards_present", False)):
                checks[name][field] = observe(gate._report_semantics, name, {**report, field: value})
        return checks
    if kind == "legacy_pr":
        records, archives = artifact_fixture("twilight-pr")
        options = {"repository": gate.prior.TWILIGHT_REPO,
                   "branch": gate.TWILIGHT_BRANCH, "pr_number": 17}
        baseline = evaluate("twilight-pr", records, archives, **options)
        def changed(mutation):
            copy_records = copy.deepcopy(records)
            if mutation == "sha": copy_records["/pulls/17"]["head"]["sha"] = "b" * 40
            elif mutation == "ref": copy_records["/pulls/17"]["head"]["ref"] = "rebrand/unreviewed"
            elif mutation == "repo": copy_records["/pulls/17"]["head"]["repo"] = {"full_name": gate.prior.REPO}
            elif mutation == "base_repo": copy_records["/pulls/17"]["base"]["repo"]["full_name"] = gate.prior.REPO
            elif mutation == "foreign_run":
                copy_records[f"/actions/runs?head_sha={SHA}&per_page=100"]["workflow_runs"][0]["repository"]["full_name"] = gate.prior.REPO
            elif mutation == "wrong_number":
                copy_records["/pulls/18"] = {**copy_records["/pulls/17"], "state": "closed"}
                return evaluate("twilight-pr", copy_records, archives, **{**options, "pr_number": 18})
            elif mutation == "wrong_account":
                return evaluate("twilight-pr", copy_records, archives,
                                **{**options, "repository": gate.prior.REPO})
            return evaluate("twilight-pr", copy_records, archives, **options)
        return {"report": baseline, "checks": sequence(changed,
                ("sha", "ref", "repo", "base_repo", "foreign_run", "wrong_account", "wrong_number"))}
    if kind == "fix_pass":
        records, archives = artifact_fixture("fix-pass")
        records.pop(f"/pulls/{gate.PR}")
        return evaluate("fix-pass", records, archives)
    if kind == "performance":
        name = "beta09-security-envelope.json"; record = artifact_safe_report(name)
        def lowered(profile):
            candidate = copy.deepcopy(record)
            candidate["profiles"][profile]["min_success_rps"] = 0.
            return gate._report_semantics(name, candidate)
        outcomes = sequence(lowered, ("adc", "adcs", "authenticated_https"))
        record["profiles"]["adcs"]["rss_growth_kib"] = 9999999
        outcomes["overgrown_rss"] = observe(gate._report_semantics, name, record)
        return outcomes
    if kind == "verified":
        return evaluate()
    if kind == "wrong_pr_main":
        records, archives = artifact_fixture()
        records[f"/pulls/{gate.PR}"]["head"]["sha"] = "b" * 40
        rejected_pr = observe(evaluate, "pr", records, archives)
        records, archives = artifact_fixture("main")
        baseline = evaluate("main", records, archives)
        records["/branches/main"]["commit"]["sha"] = "c" * 40
        return {"pr": rejected_pr, "main": baseline,
                "stale_main": observe(evaluate, "main", records, archives)}
    if kind == "digest":
        records, archives = artifact_fixture()
        first = records["/actions/runs/701/artifacts?per_page=100"]["artifacts"][0]
        archives[first["id"]] += b"changed"
        return {"changed_archive": observe(evaluate, "pr", records, archives),
                "missing_archive": observe(gate.evaluate, lambda key: records[key],
                                           lambda identifier: None, SHA)}
    if kind == "zip_safety":
        basic = {"schema": 1, "source_sha": SHA}
        changes = (("traversal", "../summary.json", basic, None),
                   ("symlink", "summary.json", basic, "summary.json"),
                   ("secret", "summary.json", {**basic, "password": "secret"}, None),
                   ("nan", "summary.json", {**basic, "nan_like": 1e999}, None),
                   ("wrong_sha", "summary.json", {"schema": 1, "source_sha": "b" * 40}, None),
                   ("missing", "other.json", basic, None),
                   ("bomb", "summary.json", {**basic, "very_large": "x" * (gate.MAX_ENTRY + 1)}, None))
        def inspect(name, record, link):
            archive = archive_bytes({name: record}, symlink=link)
            metadata = {"name": "sanitizer-address-101-1", "size_in_bytes": len(archive),
                        "digest": "sha256:" + hashlib.sha256(archive).hexdigest()}
            return gate.inspect_archive(archive, metadata, SHA)
        return {variant: observe(inspect, name, report, link)
                for variant, name, report, link in changes}
    if kind == "duplicate":
        baseline = archive_bytes({"summary.json": {"schema": 1, "source_sha": SHA}})
        def metadata(data):
            return {"name": "sanitizer-address-101-1", "size_in_bytes": len(data),
                    "digest": "sha256:" + hashlib.sha256(data).hexdigest()}
        good = gate.inspect_archive(baseline, metadata(baseline), SHA)
        output = io.BytesIO()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(output, "w") as writer:
                for _ in range(2):
                    writer.writestr("summary.json", json.dumps({"schema": 1, "source_sha": SHA}))
        duplicate = output.getvalue()
        return {"good": good, "duplicate": observe(gate.inspect_archive,
                                                     duplicate, metadata(duplicate), SHA)}
    if kind == "stage3":
        name = "stage4-ubuntu-vm-ubuntu-24.04-901-1"
        mandatory = gate._file_policy(name)[1]
        reports = {item: artifact_safe_report(item) for item in mandatory}
        def corrupt(item, key):
            altered = copy.deepcopy(reports); altered[item][key] = False
            archive = archive_bytes(altered)
            metadata = {"name": name, "size_in_bytes": len(archive),
                        "digest": "sha256:" + hashlib.sha256(archive).hexdigest()}
            return gate.inspect_archive(archive, metadata, SHA)
        return {"mandatory": sorted(mandatory),
                "stage3": observe(corrupt, "beta09-stage3-gate.json",
                                  "beta_0_9_9_old_installed_cpp_auth_browser_verified"),
                "systemd": observe(corrupt, "beta09-systemd-node.json",
                                   "actual_systemd_start_restart_stop")}
    if kind == "optional":
        records = (("twilight-stage4-name-migration.json", {
            "legacy_package": "dc24h-high-starter-ci-fixture",
            "twilight_package": "dc24h-twilight-ci-fixture",
            "legacy_hub_sha256": "c" * 64, "twilight_hub_sha256": "d" * 64,
            "production_deployment_or_migration_claim": False,
            **{field: True for field in (
                "actual_two_distinct_package_names", "clean_old_name_install",
                "new_name_refused_without_explicit_old_purge",
                "failed_new_install_refused_and_old_name_restored",
                "explicit_old_to_new_migration", "legacy_install_refused_while_twilight_installed",
                "actual_new_to_old_name_rollback", "binary_and_account_admin_hashes_verified",
                "inert_package_units_not_enabled_or_active", "systemd_owner_marker_required",
                "systemd_conflict_stopped_old_without_parallel_activation",
                "synthetic_systemd_rollback_restored_old")}}),
            ("twilight-stage4-migration-gate.json", {
                "two_distinct_package_names_transition_verified": True,
                "negative_and_failed_transition_refused_without_silent_replacement": True,
                "actual_old_new_old_package_and_unit_rehearsal_verified": True,
                "github_hosted_ci_only": True,
                "production_upgrade_or_migration_authorized": False}))
        artifact_family = "stage4-ubuntu-vm-ubuntu-24.04-901-1"
        mandatory = gate._file_policy(artifact_family)[1]
        def inspect(extra_name, extra):
            reports = {item: artifact_safe_report(item) for item in mandatory}
            reports[extra_name] = {"schema": 1, "source_sha": SHA, **extra}
            archive = archive_bytes(reports)
            meta = {"name": artifact_family, "size_in_bytes": len(archive),
                    "digest": "sha256:" + hashlib.sha256(archive).hexdigest()}
            return gate.inspect_archive(archive, meta, SHA)
        checks = {}
        for name, record in records:
            good = observe(inspect, name, record)
            bad = copy.deepcopy(record)
            bad[next(key for key, value in record.items() if type(value) is bool and value)] = False
            checks[name] = {"good": good, "forged": observe(inspect, name, bad),
                            "expected_reports": len(mandatory) + 1}
        return checks
    raise ValueError(kind)


def ports(request):
    import ncdc_ports
    kind = request["case"]
    raw_socket = socket.socket
    created = []
    class ForcedSocket:
        def __init__(self, raw, hook): self.raw, self.hook = raw, hook
        def __getattr__(self, name): return getattr(self.raw, name)
        def bind(self, address): return self.raw.bind(self.hook(address))
        def __enter__(self): return self
        def __exit__(self, *_): self.raw.close()
    if kind in ("tcp", "udp"):
        proto = socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM
        with raw_socket(socket.AF_INET, proto) as occupied:
            occupied.bind(("127.0.0.1", 0))
            if kind == "tcp": occupied.listen(1)
            busy = occupied.getsockname()[1]; forced = []
            def hook(address):
                if address == ("127.0.0.2", 0) and not forced:
                    forced.append(True)
                    return ("127.0.0.2", busy)
                return address
            def factory(*args):
                raw = raw_socket(*args); created.append(raw)
                return ForcedSocket(raw, hook)
            with mock.patch("ncdc_ports.socket.socket", side_effect=factory):
                with ncdc_ports.reserve_active_port(proto, cross_scope=True) as port:
                    collisions = {}
                    for address in ("127.0.0.1", "127.0.0.2"):
                        with raw_socket(socket.AF_INET, proto) as probe:
                            collisions[address] = observe(probe.bind, (address, port))
                    inside = {"new_port": port != busy, "created": len(created),
                              "old_closed": all(sock.fileno() == -1 for sock in created[:-2]),
                              "collisions": collisions}
            return {**inside, "all_closed": all(sock.fileno() == -1 for sock in created)}
    if kind in ("access", "exhaustion"):
        error_code = errno.EACCES if kind == "access" else errno.EADDRINUSE
        def hook(unused): raise OSError(error_code, "fixture port denied")
        def factory(*args):
            raw = raw_socket(*args); created.append(raw)
            return ForcedSocket(raw, hook)
        def attempt():
            with ncdc_ports.reserve_active_port(socket.SOCK_STREAM if kind == "access" else socket.SOCK_DGRAM,
                                                 cross_scope=True, attempts=3):
                return "unexpected reservation"
        with mock.patch("ncdc_ports.socket.socket", side_effect=factory):
            result = observe(attempt)
        return {"result": result, "created": len(created),
                "all_closed": all(sock.fileno() == -1 for sock in created)}
    if kind == "caller":
        def fail():
            with ncdc_ports.reserve_active_port(socket.SOCK_STREAM, cross_scope=True):
                raise OSError(errno.EADDRINUSE, "caller fixture failure")
        return observe(fail)
    raise ValueError(kind)


def pair_fixture(root):
    import stage1_recovery_bundle as bundle
    source = root / "source"; source.mkdir(mode=0o700)
    for name, payload in {
        "mfa.json": {"schema": 1, "accounts": {"7": "A" * 32}},
        "passkeys.json": {"schema": 1, "rpID": "localhost", "users": [], "credentials": []},
        "rate-limits.json": {"schema": 1, "buckets": []}}.items():
        target = source / name
        target.write_text(json.dumps(payload) + "\n"); target.chmod(0o600)
    for name in ("audit.jsonl", "replay.jsonl"):
        target = source / name
        target.write_bytes(b""); target.chmod(0o600)
    snapshot = root / "private-snapshot"
    bundle.private.snapshot(str(source), str(snapshot))
    dump = root / "mariadb.sql"
    dump.write_bytes(b"-- disposable test fixture\nCREATE TABLE fixture (id INT);\n")
    dump.chmod(0o600)
    pair = root / "pair"; pair.mkdir(mode=0o700)
    return dump, snapshot, pair


def paired(request):
    import stage1_recovery_bundle as bundle
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory); dump, snapshot, folder = pair_fixture(root)
        kind = request["case"]
        def create(dump_path=dump, destination=folder):
            return bundle.create_pair(dump_path, snapshot, destination, SHA)
        def verify(commit=None):
            return bundle.verified_pair(dump, snapshot, folder / bundle.NAME, commit)
        if kind == "valid":
            report = create(); first = verify(); second = verify(SHA)
            other = observe(verify, "b" * 40)
            manifest = (folder / bundle.NAME).read_text()
            return {"report": report, "matches": report == first == second,
                    "wrong_sha": other, "manifest_mode": (folder / bundle.NAME).stat().st_mode & 0o777,
                    "path_exposed": str(dump) in manifest,
                    "sql_exposed": "CREATE TABLE" in manifest}
        if kind == "corrupt":
            create()
            dump.write_bytes(b"-- corrupted dump\n")
            sql = observe(verify)
            dump.write_bytes(b"-- disposable test fixture\nCREATE TABLE fixture (id INT);\n")
            (snapshot / "mfa.json").write_text("{}")
            return {"sql": sql, "private": observe(verify)}
        if kind == "permissions":
            dump.chmod(0o644); public = observe(create)
            dump.chmod(0o600)
            link = root / "linked.sql"; link.symlink_to(dump)
            symlink = observe(create, link)
            valid = observe(create)
            overwrite = observe(create)
            return {"public": public, "symlink": symlink,
                    "valid": valid, "overwrite": overwrite}
        if kind == "manifest_nested":
            first = observe(create, dump, snapshot)
            missing = not (snapshot / bundle.NAME).exists()
            verify1 = bundle.private.verify(str(snapshot))
            alias = snapshot / ".." / snapshot.name
            alias_result = observe(create, dump, alias)
            verify2 = bundle.private.verify(str(snapshot))
            return {"nested": first, "missing": missing, "verify1": verify1,
                    "alias": alias_result, "verify2": verify2}
        raise ValueError(kind)


def candidate_fixture(root):
    import beta07_ubuntu_perf_matrix as matrix
    checkout, reports, hardening = root / "checkout", root / "reports", root / "hardening"
    fragments = {
        "CMakeLists.txt": 'project(dc24h VERSION 0.8.20\nset(DC24H_VERSION "beta-0.8.20")',
        "webadmin/src/lib/status.ts": 'WEBADMIN_VERSION = "beta-0.8.20"',
        "webadmin/tests/remote-incident-journal.test.ts": 'version: "beta-0.8.20"',
        "README.md": "Current development version: beta-0.8.20",
        "doc/README.md": "Current development version: beta-0.8.20",
        "CHANGELOG.md": "beta-0.8.17–beta-0.8.20",
        "doc/us/BETA_0.8_STAGE_V.md": "NO-GO",
        "doc/pl/BETA_0.8_STAGE_V.md": "NO-GO"}
    for path, content in fragments.items():
        target = checkout / path; target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)
    package = {"name": "dc24h-webadmin", "version": "0.8.20"}
    (checkout / "webadmin/package.json").write_text(json.dumps(package))
    lock = checkout / "webadmin/package-lock.json"
    lock.write_text(json.dumps({**package, "packages": {"": package}}))
    lock_sha = hashlib.sha256(lock.read_bytes()).hexdigest()
    profiles = {key: {"windows": 3, "samples": 3 * value["requests"], "failed_requests": 0,
                      "ci_regression_envelope_passed": True, "max_observed_p99_ms": 10}
                for key, value in matrix.POLICY.items()}
    for image in ("ubuntu-22.04", "ubuntu-24.04", "ubuntu-26.04"):
        folder = reports / image; folder.mkdir(parents=True)
        common = {"schema": 1, "source_sha": SHA, "os_image": image}
        values = {
            "beta07-supply-chain.json": {"npm_lock_sha256": lock_sha, "pinned_actions": ["pinned"]},
            "beta07-transport-performance.json": {"profiles": profiles},
            "beta08-transport-evidence.json": {"profiles": profiles, "npm_lock_sha256": lock_sha,
                "all_three_profiles_recomputed": True, "cross_protocol_throughput_equivalent": False,
                "production_sla_or_capacity_claim": False},
            "beta08-build-chain-audit.json": {"npm_lock_sha256": lock_sha,
                "runtime_and_build_chain_audited": True, "scope_enforced_by_invoking_npm": True,
                "unreviewed_high_or_critical": 0, "dependency_exceptions": [],
                "raw_advisories_exported": False},
            "beta07-bounded-faults.json": {"all_required_fault_cases_passed": True,
                                           "production_sla_claim": False},
            "beta07-dpkg-rollback.json": {"actual_dpkg_installed_upgrade_downgrade": True},
            "stage1-matched-recovery.json": {"matched_restore_completed": True},
            "beta06-integrated-chaos.json": {"ci_regression_gate_passed": True}}
        for name, value in values.items():
            (folder / name).write_text(json.dumps({**common, **value}))
    hardened = hardening / "ubuntu-24.04"; hardened.mkdir(parents=True)
    (hardened / "tsan-provenance.json").write_text(json.dumps({
        "schema": 1, "source_sha": SHA, "os_image": "ubuntu-24.04",
        "result": "passed", "suite": "beta08-tsan", "tests": 3}))
    (hardened / "fuzz-smoke.json").write_text(json.dumps({
        "schema": 1, "source_sha": SHA, "os_image": "ubuntu-24.04",
        "all_required_fuzz_checks_passed": True, "observed_runs": 1024,
        "sanitizer_findings": 0, "raw_traces_uploaded": False}))
    return checkout, reports, hardening


def candidate(request):
    from native_evidence_bridge import evaluate
    kind = request["case"]
    with tempfile.TemporaryDirectory() as directory:
        checkout, reports, hardening = candidate_fixture(Path(directory))
        def verify(sha=SHA): return evaluate(ROOT, "release08", {
            "root": str(checkout), "sha": sha, "reports": str(reports),
            "hardening": str(hardening)})
        if kind == "no_merge": return verify()
        if kind == "head_audit":
            wrong_sha = observe(verify, "b" * 40)
            target = reports / "ubuntu-24.04/beta08-build-chain-audit.json"
            record = json.loads(target.read_text()); record["runtime_and_build_chain_audited"] = False
            target.write_text(json.dumps(record))
            bad_audit = observe(verify)
            target.unlink()
            return {"wrong_sha": wrong_sha, "audit": bad_audit, "missing": observe(verify)}
        if kind == "version_scope":
            active = checkout / "webadmin/tests/remote-incident-journal.test.ts"
            active.write_text('version: "beta-0.7.20"')
            wrong_version = observe(verify)
            active.write_text('version: "beta-0.8.20"')
            report = reports / "ubuntu-22.04/beta08-build-chain-audit.json"
            record = json.loads(report.read_text()); record["scope_enforced_by_invoking_npm"] = False
            report.write_text(json.dumps(record))
            return {"version": wrong_version, "scope": observe(verify)}
        raise ValueError(kind)


def chaos(request):
    from native_cpp_gate_bridge import result
    image = "ubuntu-24.04"
    profiles = ("adc", "adcs")
    fault_cases = ("transfers.protocol.process", "adc.login.process", "adc.close.process",
                   "adcs.tls_security.process", "beta.04.stage4.recovery", "systemd.sandbox")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        records = {
            "beta06-authenticated-https.json": {
                "schema": 1, "source_sha": SHA, "os_image": image,
                "evidence": "real-account-admin-node-apache-authenticated-totp",
                "maintenance_mode": True, "hub_readonly_boundary_verified": True,
                "requests": 24, "success": 24, "failure": 0,
                "request_spacing_ms": 1100, "batch_spacing_ms": 2200,
                "capacity_claim": False, "synthetic_credentials_only": True,
                "p99_ms": 45, "max_ci_p99_ms": 2500,
                "successful_requests_per_second": 17.6,
                "cpu_mean_percent_one_core": 45,
                "rss_after_kib": {"account_admin": 1234, "gateway": 4567, "apache": 2222}},
            "beta06-restored-login.json": {
                "schema": 1, "source_sha": SHA, "os_image": image,
                "fresh_password_totp_login_accepted": True, "old_browser_cookie_refused": True,
                "revoked_passkey_login_options_refused": True, "production_recovery_claim": False,
                "real_browser_webauthn_exercised": True,
                "restored_browser_password_passkey_accepted": True,
                "restored_browser_summary_accepted": True,
                "restored_browser_assertion_replay_refused": True,
                "restored_browser_revoke_invalidated_session": True,
                "revoked_passkey_persisted_after_restart": True},
            "beta06-previous-version-rollback.json": {
                "schema": 1, "source_sha": SHA, "os_image": image,
                "historical_binary_distinct": True, "previous_binary_database_status_accepted": True,
                "fresh_mariadb_v11_and_five_private_files_restored": True,
                "previous_version": "beta-0.5.16", "current_version": "beta-0.9.20",
                "production_rollback_claim": False},
            "stage4-endurance.json": {
                "schema": 1, "source_sha": SHA, "os": image,
                "ci_regression_gate_passed": True, "production_capacity_claim": False},
            "loopback-probes.json": {
                "schema": 1, "evidence": "isolated-ubuntu-vm-only",
                "profiles": {name: {"profile": name, "requests": 12, "success": 12,
                                    "failure": 0, "capacity_claim": False} for name in profiles}},
            "beta06-authenticated-gate.json": {
                "schema": 1, "source_sha": SHA, "os_image": image,
                "ci_regression_gate_passed": True}}
        def prepare():
            for name, record in records.items(): (root / name).write_text(json.dumps(record))
            junit = root / "faults.xml"
            junit.write_text("<testsuite>" + "".join(
                f'<testcase name="{name}"/>' for name in fault_cases) + "</testsuite>")
            return junit
        def assess(junit):
            output = root / "qualified.json"
            output.unlink(missing_ok=True)
            return result(Path(__file__).resolve().parents[1], "beta06_integrated_chaos_gate",
                          ["--evidence-dir", root, "--junit", junit, "--sha", SHA,
                           "--os-image", image], output)
        if request["case"] == "valid":
            junit = prepare()
            return assess(junit)
        baseline = copy.deepcopy(records)
        def mutate(name):
            nonlocal records
            records = copy.deepcopy(baseline)
            junit = prepare()
            if name == "missing": (root / "beta06-restored-login.json").unlink()
            elif name == "no_browser":
                records["beta06-restored-login.json"]["restored_browser_password_passkey_accepted"] = False
                prepare()
            elif name in ("sha", "os", "fake_success", "rss"):
                payload = records["beta06-authenticated-https.json"]
                if name == "sha": payload["source_sha"] = "b" * 40
                if name == "os": payload["os_image"] = "debian-13"
                if name == "fake_success": payload["success"] = True
                if name == "rss": payload["rss_after_kib"] = {}
                prepare()
            else:
                first = fault_cases[0]
                if name == "no_fault": junit.write_text("<testsuite/>")
                if name in ("skipped", "failed"):
                    junit.write_text(f'<testsuite><testcase name="{first}"><{name}/></testcase></testsuite>')
                if name == "duplicate": junit.write_text("<testsuite>" + "".join(
                    f'<testcase name="{item}"/>' for item in fault_cases) +
                    f'<testcase name="{first}"/></testsuite>')
            return assess(junit)
        return sequence(mutate, ("missing", "sha", "os", "fake_success", "rss", "no_browser",
                                 "no_fault", "skipped", "failed", "duplicate"))


def rotation(request):
    import beta06_gateway_token_rotation as gate
    now = 1_800_000_000_000
    def fixture(root, starts):
        root.chmod(0o700)
        token = root / "api.token"; token.write_text("a" * 64 + "\n"); token.chmod(0o600)
        limiter = root / "rate-limits.json"
        limiter.write_text(json.dumps({"schema": 1, "buckets": [
            {"key": "f" * 64, "count": 1, "starts": starts}]}) + "\n")
        limiter.chmod(0o600)
        return token, limiter
    def rotate(root, action, token, limiter):
        return gate.rotate(action, token=token, candidate=root / "api.next",
                           backup=root / "api.previous", limiter=limiter, now_ms=now)
    kind = request["case"]
    if kind == "active":
        outcomes = {}
        for key, starts in (("current", now), ("recent", now - 60000), ("future", now + 1)):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory); token, limiter = fixture(root, starts)
                outcome = observe(rotate, root, "prepare", token, limiter)
                outcomes[key] = {"result": outcome, "candidate_created": (root / "api.next").exists(),
                                 "original_kept": token.read_bytes() == b"a" * 64 + b"\n"}
        return outcomes
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory); token, limiter = fixture(root, now - (120000 if kind == "roundtrip" else 70000))
        old = token.read_bytes(); old_limiter = limiter.read_bytes()
        if kind == "roundtrip":
            prepared = rotate(root, "prepare", token, limiter)
            after_prepare = token.read_bytes() == old
            candidate_mode = (root / "api.next").stat().st_mode & 0o777
            committed = rotate(root, "commit", token, limiter)
            new_token = token.read_bytes() != old
            previous = (root / "api.previous").read_bytes() == old
            rate_preserved = limiter.read_bytes() == old_limiter
            rolled_back = rotate(root, "rollback", token, limiter)
            return {"prepare": prepared, "original_after_prepare": after_prepare,
                    "candidate_mode": candidate_mode, "commit": committed,
                    "new_token": new_token, "previous": previous,
                    "rate_preserved": rate_preserved, "rollback": rolled_back,
                    "original_recovered": token.read_bytes() == old,
                    "backup_gone": not (root / "api.previous").exists()}
        link = root / "api.next"; link.symlink_to(token)
        bad_link = observe(rotate, root, "prepare", token, limiter)
        link.unlink()
        initial = observe(rotate, root, "prepare", token, limiter)
        reprepare = observe(rotate, root, "prepare", token, limiter)
        premature_rollback = observe(rotate, root, "rollback", token, limiter)
        token.unlink(); token.symlink_to(link)
        tampered_token = observe(rotate, root, "commit", token, limiter)
        return {"symlink_candidate": bad_link, "prepare": initial,
                "reprepare": reprepare, "rollback": premature_rollback,
                "symlink_token": tampered_token}


def capture(request):
    from unittest.mock import MagicMock
    import stage1_matched_recovery_tests as matched
    kind = request["case"]
    class FakeInput:
        def __init__(self): self.writes = []
        def write(self, data): self.writes.append(data)
        def flush(self): pass
        def close(self): pass
    class FakeOutput:
        def __init__(self, marker): self.marker = marker
        def readline(self): return self.marker
        def close(self): pass
    with tempfile.TemporaryDirectory() as directory:
        created = 0
        def fake_db(marker=b"CI_LOCKED\n", ready=True):
            nonlocal created
            created += 1
            db = matched.IsolatedDatabase(Path(directory) / f"db-{created}")
            db.proc = MagicMock(); db.proc.poll.return_value = None
            client = MagicMock(); client.poll.return_value = None
            client.stdin = FakeInput(); client.stdout = FakeOutput(marker)
            selector = MagicMock(); selector.select.return_value = [object()] if ready else []
            context = MagicMock(); context.__enter__.return_value = selector
            return db, client, context
        def execute(db, client, selector):
            with mock.patch.object(matched.subprocess, "Popen", return_value=client):
                with mock.patch.object(matched.selectors, "DefaultSelector", return_value=selector):
                    with db.locked_offline_capture():
                        return [data.decode() for data in client.stdin.writes]
        if kind == "locked":
            db, client, selector = fake_db()
            writes_during_capture = execute(db, client, selector)
            return {
                "writes_during_capture": writes_during_capture,
                "writes_after_capture": [data.decode() for data in client.stdin.writes],
                "wait_calls": [{"args": call.args, "kwargs": call.kwargs}
                               for call in client.wait.call_args_list],
            }
        if kind == "invalid_marker":
            outcomes = {}
            for label, marker, ready in (("timeout", b"CI_LOCKED\n", False),
                                          ("wrong_marker", b"not_locked\n", True)):
                db, client, selector = fake_db(marker, ready)
                outcomes[label] = {"result": observe(execute, db, client, selector),
                                   "unlocked": any(b"UNLOCK" in item for item in client.stdin.writes)}
            return outcomes
        if kind == "disconnected":
            db = matched.IsolatedDatabase(Path(directory) / "db")
            def enter():
                with db.locked_offline_capture():
                    return "incorrectly allowed"
            with mock.patch.object(matched.subprocess, "Popen") as popen:
                result = observe(enter)
                return {"result": result, "client_started": popen.called}
    raise ValueError(kind)


def signed_pair(root):
    import beta08_recovery_auth as auth
    import stage1_recovery_bundle as pair
    import stage4_private_recovery_drill as private
    dump, snapshot, folder = pair_fixture(root)
    pair.create_pair(dump, snapshot, folder, SHA)
    trust = root / "trust"; trust.mkdir(mode=0o700)
    key, ledger = trust / "key", trust / "ledger"
    private.write_private(trust, "key", b"K" * 32)
    auth.initialize_ledger(ledger)
    detached = root / "auth"; detached.mkdir(mode=0o700)
    key_id = auth.sign(folder, key, detached)
    return dump, snapshot, folder, key, ledger, detached, key_id


def fix_pass(request):
    import stat
    import beta08_recovery_auth as auth
    import stage1_recovery_bundle as pair
    import stage4_private_recovery_drill as private
    kind = request["case"]
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        if kind == "parent_alias":
            real = root / "real"; real.mkdir(mode=0o700)
            state = real / "state"; state.mkdir(mode=0o700)
            private.write_private(state, "input", b"synthetic\n")
            moved = root / "moved"; swapped = False
            original_open = os.open
            def swap(path, flags, *args, **kwargs):
                nonlocal swapped
                if not swapped and Path(path) == state and flags & os.O_DIRECTORY:
                    real.rename(moved); real.symlink_to(moved, target_is_directory=True)
                    swapped = True
                return original_open(path, flags, *args, **kwargs)
            with mock.patch.object(private.os, "open", side_effect=swap):
                refused_read = observe(private.read_private, state, "input", 128)
            refused_write = observe(private.write_private, state, "must-not-exist", b"test")
            return {"read": refused_read, "write": refused_write, "swapped": swapped,
                    "source_intact": (moved / "state/input").read_bytes() == b"synthetic\n",
                    "unexpected_output": (moved / "state/must-not-exist").exists()}
        if kind == "traversal":
            state = root / "state"; state.mkdir(mode=0o700)
            private.write_private(state, "input", b"example\n")
            traversal = observe(private.private_directory, state / ".." / "state")
            (state / "alias").symlink_to(state / "input")
            link = observe(private.read_private, state, "alias", 128)
            parent = observe(private.read_private, state, "../input", 128)
            return {"traversal": traversal, "symlink": link, "parent": parent}
        if kind in ("inode_swap", "inplace_sql"):
            dump = root / "state.sql"
            dump.write_bytes(b"original synthetic SQL fixture\n"); dump.chmod(0o600)
            changed = False; original_read = os.read
            if kind == "inode_swap":
                replacement = root / "new.sql"
                replacement.write_bytes(dump.read_bytes()); replacement.chmod(0o600)
                def swap_read(fd, length):
                    nonlocal changed
                    content = original_read(fd, length)
                    if not changed:
                        replacement.replace(dump); changed = True
                    return content
                with mock.patch.object(pair.os, "read", side_effect=swap_read):
                    outcome = observe(pair.private_hash, dump, pair.MAX_DUMP)
            else:
                frozen = dump.stat(); original_fstat = os.fstat; original_stat = os.stat
                def fstat(fd):
                    data = original_fstat(fd)
                    return frozen if stat.S_ISREG(data.st_mode) else data
                def stat_path(path, *args, **kwargs):
                    if path == dump.name and kwargs.get("dir_fd") is not None:
                        return frozen
                    return original_stat(path, *args, **kwargs)
                def rewrite(fd, length):
                    nonlocal changed
                    content = original_read(fd, length)
                    if not changed:
                        dump.write_bytes(b"modified synthetic SQL fixture\n"); changed = True
                    return content
                with mock.patch.object(pair.os, "fstat", side_effect=fstat):
                    with mock.patch.object(pair.os, "stat", side_effect=stat_path):
                        with mock.patch.object(pair.os, "read", side_effect=rewrite):
                            outcome = observe(pair.private_hash, dump, pair.MAX_DUMP)
            return {"result": outcome, "changed": changed}
        if kind in ("ledger_before", "ledger_after"):
            dump, snapshot, folder, key, ledger, detached, key_id = signed_pair(root)
            trust = root / "trust"; replacement = trust / "replacement"
            private.write_private(trust, "replacement", b"")
            swapped = False
            def verify():
                return auth.verify(dump, snapshot, folder, SHA, detached,
                                   key, key_id, ledger, consume=True)
            if kind == "ledger_before":
                original_stat = os.stat
                def swap_before(path, *args, **kwargs):
                    nonlocal swapped
                    if path == ledger.name and kwargs.get("dir_fd") is not None and not swapped:
                        replacement.replace(ledger); swapped = True
                    return original_stat(path, *args, **kwargs)
                with mock.patch.object(auth.os, "stat", side_effect=swap_before):
                    outcome = observe(verify)
            else:
                original_write = os.write
                def swap_after(fd, data):
                    nonlocal swapped
                    count = original_write(fd, data)
                    if not swapped and len(data) == 65 and data.endswith(b"\n"):
                        replacement.replace(ledger); swapped = True
                    return count
                with mock.patch.object(auth.os, "write", side_effect=swap_after):
                    outcome = observe(verify)
            return {"result": outcome, "swapped": swapped,
                    "ledger_empty": ledger.read_bytes() == b""}
        raise ValueError(kind)


def stage3_fixture(root):
    import beta07_recovery_preflight as preflight
    import beta08_recovery_auth as auth
    import stage1_recovery_bundle as pair
    import stage4_private_recovery_drill as private
    dump, snapshot, folder = pair_fixture(root)
    rows = ",".join(
        f"({version},'{name.decode()}','{checksum.decode()}','2026-11-24 00:00:00','applied')"
        for version, (name, checksum) in preflight.expected_migration_identities().items())
    dump.write_text("CREATE TABLE `dc24h_schema_migrations` (\n"
                    "  `version` int unsigned NOT NULL\n);\n"
                    f"INSERT INTO `dc24h_schema_migrations` VALUES {rows};\n")
    pair.create_pair(dump, snapshot, folder, SHA)
    trust = root / "trust"; trust.mkdir(mode=0o700)
    key, ledger = trust / "key", trust / "ledger"
    private.write_private(trust, "key", b"K" * 32)
    auth.initialize_ledger(ledger)
    detached = root / "auth"; detached.mkdir(mode=0o700)
    key_id = auth.sign(folder, key, detached)
    return dump, snapshot, folder, key, ledger, detached, key_id


def stage3(request):
    from contextlib import contextmanager
    import beta07_recovery_preflight as preflight
    import beta08_recovery_auth as auth
    import stage4_private_recovery_drill as private
    kind = request["case"]
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        dump, snapshot, folder, key, ledger, detached, key_id = stage3_fixture(root)
        sql, state = root / "new-sql", root / "new-state"
        def preflight_check(sha=SHA):
            return preflight.preflight(dump, snapshot, folder, sha, sql, state)
        def auth_check(consume=False):
            return auth.verify(dump, snapshot, folder, SHA, detached,
                               key, key_id, ledger, consume=consume)
        if kind == "restored_once":
            result = preflight_check(); authenticated = auth_check(consume=True)
            sql_created = sql.exists(); restored = private.restore_to_fresh_directory(snapshot, state)
            return {"preflight": result, "authenticated": authenticated,
                    "sql_created": sql_created, "restored": restored,
                    "state_files": sorted(item.name for item in state.iterdir()),
                    "reused": observe(auth_check), "source_verified": private.verify(snapshot)}
        if kind == "wrong_generation":
            invalids = {sha: observe(preflight_check, sha) for sha in ("b" * 40, "c" * 40)}
            (snapshot / "replay.jsonl").unlink()
            return {"commits": invalids, "torn": observe(auth_check, True),
                    "ledger_empty": ledger.read_bytes() == b"", "state_created": state.exists()}
        if kind == "sql_inode_swap":
            replacement = root / "replacement.sql"
            replacement.write_bytes(dump.read_bytes()); replacement.chmod(0o600)
            source_stream = private.read_private_stream; swapped = False
            class Reader:
                def __init__(self, source): self.source = source
                def fileno(self): return self.source.fileno()
                def readline(self, length):
                    nonlocal swapped
                    data = self.source.readline(length)
                    if not swapped:
                        replacement.replace(dump); swapped = True
                    return data
            @contextmanager
            def injected(path):
                with source_stream(path) as source:
                    yield Reader(source)
            with mock.patch.object(preflight.private, "read_private_stream", side_effect=injected):
                result = observe(preflight_check)
            return {"result": result, "swapped": swapped,
                    "ledger_empty": ledger.read_bytes() == b"",
                    "sql_created": sql.exists(), "state_created": state.exists(),
                    "authenticated_after_swap": observe(auth_check)}
        raise ValueError(kind)


def cold_start(request):
    import beta08_recovery_auth as auth
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory); dump, _, folder = pair_fixture(root)
        source = root / "source"
        (source / "rate-limits.json").write_text(
            '{"schema":1,"buckets":[{"key":"' + "a" * 64 + '","count":4,"starts":1000}]}\n')
        (source / "replay.jsonl").write_text('{"actor":"7","step":4}\n')
        timestamp, previous, event = "2026-01-01T00:00:00.000Z", "0" * 64, "login_refused"
        digest = hashlib.sha256(json.dumps([1, 1, previous, event, timestamp],
                            separators=(",", ":")).encode()).hexdigest()
        (source / "audit.jsonl").write_text(json.dumps({"schema": 1, "sequence": 1,
            "previous": previous, "event": event, "at": timestamp, "digest": digest}) + "\n")
        snapshot = root / "matched-private"
        auth.private.snapshot(str(source), str(snapshot))
        auth.pair.create_pair(dump, snapshot, folder, SHA)
        trust = root / "trusted"; trust.mkdir(mode=0o700)
        key = trust / "key"; auth.private.write_private(trust, "key", b"K" * 32)
        ledger = trust / "accepted"; auth.initialize_ledger(ledger)
        detached = root / "detached"; detached.mkdir(mode=0o700)
        key_id = auth.sign(folder, key, detached)
        args = (dump, snapshot, folder, SHA, detached, key, key_id, ledger)
        baseline = observe(auth.verify, *args)
        changes = (("mfa.json", b"A" * 32, b"B" * 32),
                   ("replay.jsonl", b'"step":4', b'"step":1'),
                   ("audit.jsonl", b"login_refused", b"route_refused"),
                   ("passkeys.json", b"localhost", b"localhosu"),
                   ("rate-limits.json", b'"count":4', b'"count":1'))
        checks = {}
        for name, before, after in changes:
            path = snapshot / name; original = path.read_bytes(); metadata = path.stat()
            forged = original.replace(before, after)
            try:
                path.write_bytes(forged)
                os.utime(path, ns=(metadata.st_atime_ns, metadata.st_mtime_ns))
                checks[name] = {"changed": forged != original,
                                "same_size": len(forged) == len(original),
                                "same_mtime": path.stat().st_mtime_ns == metadata.st_mtime_ns,
                                "forged": observe(auth.verify, *args)}
            finally:
                path.write_bytes(original)
                os.utime(path, ns=(metadata.st_atime_ns, metadata.st_mtime_ns))
            checks[name]["restored"] = observe(auth.verify, *args)
        return {"baseline": baseline, "checks": checks,
                "ledger_empty": ledger.read_bytes() == b""}


def postrollback(request):
    import shutil
    import subprocess
    from stage1_matched_recovery_tests import make_gateway_fixture
    root = Path(__file__).resolve().parents[1]
    if not shutil.which("node") or not (root / "webadmin/node_modules/tsx").is_dir():
        return {"skipped": True, "reason": "Node + tsx dependencies unavailable"}
    with tempfile.TemporaryDirectory() as directory:
        restored = Path(directory) / "restored"; restored.mkdir(mode=0o700)
        make_gateway_fixture(restored)
        def execute(consumed=False):
            env = dict(os.environ, CI="true", GITHUB_ACTIONS="true",
                       RUNNER_ENVIRONMENT="github-hosted", RUNNER_OS="Linux")
            command = ["node", "--import", "tsx", "tests/beta08-postrollback-state.ts", str(restored)]
            if consumed:
                command.append("--expect-consumed")
            return subprocess.run(command, cwd=root / "webadmin", env=env,
                                  capture_output=True, timeout=15, check=False)
        if request["case"] == "reopen":
            first = execute()
            lines = len((restored / "replay.jsonl").read_text().splitlines())
            restart = execute(True)
            return {"exit_codes": [first.returncode, restart.returncode], "replay_lines": lines}
        if request["case"] == "unrevoked":
            path = restored / "passkeys.json"
            data = json.loads(path.read_text()); data["credentials"][0]["revokedAt"] = None
            path.write_text(json.dumps(data) + "\n")
            completed = execute()
            return {
                "exit": completed.returncode,
                "revocation_assertion": b"revoked synthetic credential must remain denied" in completed.stderr,
            }
        raise ValueError(request["case"])


def deb_package(request):
    import beta07_ci_deb as deb
    import shutil
    import subprocess
    kind = request["case"]
    if kind != "invalid" and (not shutil.which("dpkg-deb") or not shutil.which("dpkg") or
                              subprocess.check_output(["dpkg", "--print-architecture"]).strip() != b"amd64"):
        return {"skipped": True, "reason": "amd64 dpkg tools unavailable"}
    def field(archive):
        return subprocess.check_output(["dpkg-deb", "--field", str(archive)]).decode()
    def control(archive):
        return subprocess.check_output(["dpkg-deb", "--ctrl-tarfile", str(archive)])
    def extract(archive, target):
        subprocess.run(["dpkg-deb", "--extract", str(archive), str(target)],
                       check=True, stdout=subprocess.DEVNULL)
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        binary = root / "fake-binary"
        binary.write_bytes(b"#!/bin/sh\necho test-only\n"); binary.chmod(0o700)
        if kind == "distinct_packages":
            old = root / "old"; old.write_bytes(b"#!/bin/sh\necho old\n"); old.chmod(0o700)
            newer = root / "new"; newer.write_bytes(b"#!/bin/sh\necho new\n"); newer.chmod(0o700)
            legacy = deb.build(old, root / "legacy-stage", deb.VERSIONS["previous"], SHA,
                               account_admin=old, legacy=True)
            modern = deb.build(newer, root / "modern-stage", deb.VERSIONS["current"], "b" * 40,
                               account_admin=newer)
            checks = {}
            for archive, name, conflict, hub, admin, unit, doc, content in (
                    (legacy, deb.LEGACY_PACKAGE, deb.PACKAGE, deb.LEGACY_BIN,
                     deb.LEGACY_ADMIN_BIN, deb.LEGACY_UNIT_PATH, deb.LEGACY_DOC_PATH, old.read_bytes()),
                    (modern, deb.PACKAGE, deb.LEGACY_PACKAGE, deb.BIN,
                     deb.ADMIN_BIN, deb.UNIT_PATH, deb.DOC_PATH, newer.read_bytes())):
                text = field(archive); tar = control(archive)
                extracted = root / (name + "-extract"); extract(archive, extracted)
                unit_body = (extracted / unit).read_text()
                checks[name] = {"package": "Package: " + name + "\n" in text,
                                "conflict": "Conflicts: " + conflict + "\n" in text,
                                "replaces": "Replaces:" in text, "provides": "Provides:" in text,
                                "breaks": "Breaks:" in text, "preinst": b"preinst" in tar,
                                "postinst": b"postinst" in tar,
                                "hub_matches": (extracted / hub).read_bytes() == content,
                                "admin_matches": (extracted / admin).read_bytes() == content,
                                "inert_unit": "ConditionPathExists=/__dc24h_ci_fixture_never_start__" in unit_body,
                                "explicit_binary": "ExecStart=/" + hub + " --version" in unit_body,
                                "unit_installed": "[Install]" in unit_body,
                                "provenance": "source-sha=" in (extracted / doc).read_text()}
            for item in (deb.VERSIONS["current"], deb.FAILED_UPGRADE_VERSION):
                checks["legacy_" + item] = observe(deb.build, old, root / "rejected-legacy",
                                                     item, SHA, legacy=True)
            checks["legacy_postinst"] = observe(deb.build, old, root / "rejected-legacy",
                                                 deb.VERSIONS["previous"], SHA,
                                                 legacy=True, fail_postinst=True)
            checks["rejected_created"] = (root / "rejected-legacy").exists()
            return checks
        if kind == "manifest":
            archive = deb.build(binary, root / "stage", deb.VERSIONS["current"], SHA)
            text = field(archive); tar = control(archive)
            extracted = root / "extract"; extract(archive, extracted)
            unit = (extracted / deb.UNIT_PATH).read_text()
            provenance = (extracted / deb.DOC_PATH).read_text()
            return {"archive": archive.is_file(),
                    "package": "Package: " + deb.PACKAGE in text,
                    "dependencies": "Depends: libc6, libstdc++6" in text,
                    "conflict": "Conflicts: " + deb.LEGACY_PACKAGE in text,
                    "replaces": "Replaces:" in text,
                    "control_scripts": tar.count(b"#!/bin/sh"),
                    "hub_matches": (extracted / deb.BIN).read_bytes() == binary.read_bytes(),
                    "inert_unit": "ConditionPathExists=/__dc24h_ci_fixture_never_start__" in unit,
                    "wanted_by": "WantedBy" in unit,
                    "source_sha": "source-sha=" + SHA in provenance,
                    "binary_sha": "binary-sha256=" + hashlib.sha256(binary.read_bytes()).hexdigest() in provenance,
                    "overwrite": observe(deb.build, binary, root / "stage", deb.VERSIONS["current"], SHA)}
        if kind in ("preunpack", "postunpack"):
            pre = kind == "preunpack"
            version = deb.FAILED_UPGRADE_VERSION if pre else deb.FAILED_POSTINST_VERSION
            archive = deb.build(binary, root / "failed-stage", version, "b" * 40,
                                fail_preinst=pre, fail_postinst=not pre)
            tar = control(archive)
            result = {"script_present": (b"preinst" if pre else b"postinst") in tar,
                      "exit_proven": (b"#!/bin/sh\nexit 41\n" if pre else b"#!/bin/sh\nexit 42\n") in tar,
                      "version": subprocess.check_output(["dpkg-deb", "--field", str(archive),
                                                          "Version"]).decode().strip()}
            if pre:
                result["normal_failed_version"] = observe(deb.build, binary, root / "unsafe",
                                                           version, "b" * 40)
                result["preinst_normal"] = observe(deb.build, binary, root / "unsafe",
                                                   deb.VERSIONS["current"], "b" * 40,
                                                   fail_preinst=True)
            else:
                result["normal_failed_version"] = observe(deb.build, binary, root / "unsafe",
                                                           version, "b" * 40)
                result["both_scripts"] = observe(deb.build, binary, root / "unsafe",
                                                 version, "b" * 40,
                                                 fail_preinst=True, fail_postinst=True)
            result["unsafe_created"] = (root / "unsafe").exists()
            return result
        if kind == "maintenance":
            hub, admin = root / "hub", root / "maintenance"
            hub.write_bytes(b"#!/bin/sh\nexit 0\n"); admin.write_bytes(b"#!/bin/sh\nexit 1\n")
            hub.chmod(0o700); admin.chmod(0o700)
            archive = deb.build(hub, root / "previous", deb.VERSIONS["previous"], SHA,
                                account_admin=admin)
            extracted = root / "extract"; extract(archive, extracted)
            provenance = (extracted / deb.DOC_PATH).read_text()
            return {"admin_matches": (extracted / deb.ADMIN_BIN).read_bytes() == admin.read_bytes(),
                    "admin_hashed": "account-admin-sha256=" +
                        hashlib.sha256(admin.read_bytes()).hexdigest() in provenance,
                    "missing": observe(deb.build, hub, root / "rejected", deb.VERSIONS["previous"],
                                       SHA, account_admin=root / "missing"),
                    "rejected_created": (root / "rejected").exists()}
        if kind == "invalid":
            outcomes = {"version": observe(deb.build, root / "missing", root / "staging",
                                           "0.7.99", SHA),
                        "sha": observe(deb.build, root / "missing", root / "staging",
                                       deb.VERSIONS["previous"], "no-sha")}
            outcomes["staging_created"] = (root / "staging").exists()
            return outcomes
    raise ValueError(kind)
