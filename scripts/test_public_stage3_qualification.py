"""Offline Stage III protocol, PTY, workflow and evidence regressions."""

import errno
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

import public_stage3_external_probe as base
import public_stage3_qualification_external as external
import stage3_compat as evidence
import stage3_compat as fixtures

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
from native_cpp_gate_bridge import executable


class FakePeer:
    def __init__(self, *chunks):
        self.chunks = list(chunks)
        self.sent = []

    def settimeout(self, _):
        pass

    def recv(self, _):
        return self.chunks.pop(0) if self.chunks else b""

    def sendall(self, value):
        self.sent.append(value)

    def close(self):
        pass


class ADCReaderTests(unittest.TestCase):
    def test_reader_retains_overshoot_and_ignores_unrelated_disconnects(self):
        peer = FakePeer(b"BMSG ABCD first\nIQUI JJJJ DIprivate\nBSCH ABCD ANsecond\n")
        reader = external.Reader(peer, b"ABCD")
        self.assertEqual(reader.until(lambda line: line.startswith(b"BMSG"), "chat"), b"BMSG ABCD first")
        self.assertEqual(reader.until(lambda line: line.startswith(b"BSCH"), "search"), b"BSCH ABCD ANsecond")
        self.assertEqual((reader.message_frames, reader.search_frames), (1, 1))

    def test_status_redacts_hub_text(self):
        reader = external.Reader(FakePeer(b"ISTA 200 Permission\\sdenied FCBINF XXprivate-token\n"))
        with self.assertRaisesRegex(evidence.Mismatch, "^ADC rejected update with ISTA 200$"):
            reader.until(lambda _: False, "update")

    def test_expected_status_is_observable(self):
        reader = external.Reader(FakePeer(b"ISTA 244 Login\\srequired\n"))
        self.assertTrue(reader.until(lambda line: line.startswith(b"ISTA 244 "), "denial"))

    def test_own_quit_is_fatal_without_disclosing_sid(self):
        reader = external.Reader(FakePeer(b"IQUI ABCD DIsecret\n"), b"ABCD")
        with self.assertRaisesRegex(evidence.Mismatch, "^Own ADC session was disconnected during chat$"):
            reader.until(lambda _: False, "chat")

    def test_login_returns_presences_before_and_after_identity(self):
        peer = FakePeer(
            b"ISUP ADBASE ADTIGR\nISID ABCD\nIINF CT32\nBINF EFGH NIexisting IDwrong\n"
            b"BINF ABCD NIprobe IDexpected\nBINF IJKL NIanother IDother\n")
        with mock.patch.object(base, "open_tls", return_value=peer):
            tls, sid, pending = base.connect_guest(None, b"probe", identity=(b"synthetic-pid", b"expected"))
        self.assertIs(tls, peer)
        self.assertEqual(sid, b"ABCD")
        self.assertEqual(pending, b"BINF EFGH NIexisting IDwrong\nBINF IJKL NIanother IDother\n")

    def test_guest_rejects_wrong_identity_disclosed_pid_or_privileged_type(self):
        for frame in (b"BINF ABCD NInotExpected IDexpected", b"BINF ABCD NIprobe IDanother",
                      b"BINF ABCD NIprobe IDexpected PDhidden", b"BINF ABCD NIprobe IDexpected CT4"):
            with self.subTest(frame=frame):
                self.assertFalse(base.guest_identity(frame, b"probe", b"expected"))

    def test_active_client_update_does_not_advertise_hub_address(self):
        one, two, replacement = (mock.Mock(sid=sid) for sid in (b"ABCD", b"EFGH", b"IJKL"))
        for peer in (one, two, replacement):
            peer.until.return_value = b"BINF " + peer.sid + b" NItest"
        with mock.patch.object(external, "guest") as guest_call, mock.patch.object(external, "see_identity"):
            guest_call.side_effect = [external.nullcontext(peer) for peer in (one, two, replacement)]
            external.check_two_client_protocol(None, None, {})
        frames = [call.args[0] for call in one.send.call_args_list]
        self.assertIn(b"BINF ABCD SUTCP4", frames)
        metadata = [frame for frame in frames if frame.startswith(b"BINF ")]
        self.assertFalse(any(b"I4" in base.inf_fields(frame) for frame in metadata))
        self.assertFalse(any(base.IPV4.encode() in frame for frame in metadata))
        self.assertTrue(any(frame.startswith(b"DCTM ABCD EFGH ") for frame in frames))


class PTYTests(unittest.TestCase):
    def test_ncdc_input_clears_line_and_submits_carriage_return(self):
        with mock.patch.object(external, "write_terminal") as write:
            external.send_ncdc(91, "test-message")
        write.assert_called_once_with(91, b"\x15test-message\r")

    def test_ncdc_tab_selection_uses_documented_alt_two(self):
        with mock.patch.object(external, "write_terminal") as write:
            external.select_ncdc_hub_tab(91)
        write.assert_called_once_with(91, b"\x1b2")

    def test_partial_and_interrupted_pty_writes(self):
        with mock.patch.object(external.select, "select", return_value=([], [91], [])), mock.patch.object(
                external.os, "write", side_effect=[2, BlockingIOError, 2]) as write:
            external.write_terminal(91, b"abcd")
        self.assertEqual([call.args[1] for call in write.call_args_list], [b"abcd", b"cd", b"cd"])

    def test_pty_write_timeout_is_explicit(self):
        with mock.patch.object(external.select, "select", return_value=([], [], [])):
            with self.assertRaisesRegex(evidence.Mismatch, "did not become writable"):
                external.write_terminal(91, b"input")

    def test_split_marker_requires_a_fresh_observation(self):
        terminal = external.NcdcTerminal()
        terminal.observe(b"actual-marker")
        terminal.watch(b"actual-marker")
        terminal.observe(b"private-actual-")
        self.assertFalse(terminal.expected[b"actual-marker"])
        terminal.observe(b"marker-private")
        self.assertTrue(terminal.expected[b"actual-marker"])
        self.assertLess(len(terminal._tail), len(b"actual-marker"))

    def test_screen_must_render_expected_marker_with_process_alive(self):
        terminal = external.NcdcTerminal()
        process = mock.Mock()
        process.poll.return_value = None
        terminal.watch(b"synthetic-marker")
        with mock.patch.object(external, "drain_ncdc_terminal", side_effect=[
            None, terminal.observe(b"private-unrelated")
        ]), mock.patch.object(external.time, "monotonic", side_effect=[0, 0, 0.25, 2]):
            with self.assertRaisesRegex(evidence.Mismatch, "^ncdc terminal update timed out; output activity=True$"):
                external.await_ncdc_screen(terminal, 91, process, b"synthetic-marker", timeout=1)
        process.poll.return_value = 2
        with self.assertRaisesRegex(evidence.Mismatch, "ncdc exited"):
            external.await_ncdc_screen(terminal, 91, process, b"synthetic-marker", timeout=1)

    def test_drain_detects_terminal_eof(self):
        with mock.patch.object(external.select, "select", return_value=([91], [], [])), mock.patch.object(
                external.os, "read", return_value=b""):
            with self.assertRaisesRegex(evidence.Mismatch, "terminal output ended"):
                external.drain_ncdc_terminal(91, external.NcdcTerminal())

    def test_independent_frame_poll_drains_pty_between_adc_waits(self):
        terminal = external.NcdcTerminal()
        reader, process = mock.Mock(), mock.Mock()
        process.poll.return_value = None
        reader.until.side_effect = [external.FrameTimeout, b"BMSG ABCD synthetic"]
        with mock.patch.object(external, "drain_ncdc_terminal") as drain:
            frame = external.await_ncdc_frame(reader, 91, process, lambda _: True, "chat", 1, terminal)
        self.assertEqual(frame, b"BMSG ABCD synthetic")
        self.assertEqual(drain.call_count, 2)

    def test_observer_timeout_excludes_terminal_content(self):
        terminal = external.NcdcTerminal()
        terminal.observe(b"private-other-user")
        reader, process = mock.Mock(message_frames=1, search_frames=1), mock.Mock()
        process.poll.return_value = None
        reader.until.side_effect = external.FrameTimeout
        with mock.patch.object(external, "drain_ncdc_terminal"), mock.patch.object(
                external.time, "monotonic", side_effect=[0, 0, 0.1, 1.1]):
            with self.assertRaisesRegex(evidence.Mismatch, "output activity=True") as caught:
                external.await_ncdc_frame(reader, 91, process, lambda _: False, "chat", 1, terminal)
        self.assertNotIn("private-other-user", str(caught.exception))

    def test_attribution_requires_exact_sid_and_marker(self):
        frame = b"BMSG ABCD synthetic"
        self.assertTrue(external.attributed(frame, b"BMSG", b"synthetic", frame))
        self.assertFalse(external.attributed(b"BMSG ABCD synthetic-extra", b"BMSG", b"synthetic", frame))
        with self.assertRaises(evidence.Mismatch):
            external.attributed(b"BMSG EFGH synthetic", b"BMSG", b"synthetic", frame)
        for sender, marker, matched in ((b"ABCD", b"synthetic", True), (b"EFGH", b"synthetic", False),
                                        (b"ABCD", b"synthetic-extra", False)):
            self.assertEqual(external.is_ncdc_search_frame(b"FSCH " + sender + b" +TCP4 AN" + marker,
                                                          b"ABCD", b"synthetic"), matched)

    def test_ncdc_pin_is_derived_from_verified_der(self):
        context = mock.MagicMock()
        peer = mock.MagicMock()
        peer.getpeercert.return_value = b"sample public DER"
        with mock.patch.object(base, "open_tls") as connect:
            connect.return_value.__enter__.return_value = peer
            url = external.fingerprint_url(context)
        self.assertEqual(url, f"adcs://{base.FQDN}:1512/?kp=SHA256/{external.keyprint(b'sample public DER')}")
        connect.assert_called_once_with(context, (base.IPV4, base.ADCS_PORT), base.FQDN)


class PolicyTests(unittest.TestCase):
    def test_owner_external_snapshot_guard_rejects_wrong_identity_and_mode(self):
        sha = "a" * 40
        env = {
            "GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_REPOSITORY": "adrianf87/dc24h.eu", "GITHUB_ACTOR": "adrianf87",
            "GITHUB_TRIGGERING_ACTOR": "adrianf87", "GITHUB_REF": "refs/heads/candidate",
            "RUNNER_ENVIRONMENT": "github-hosted", "PRODUCTION_RESTARTS_ACK": "false",
            "GITHUB_SHA": sha, "PREMERGE_CANDIDATE_SHA": sha,
            "OWNER_CONFIRMATION": "RUN_STAGE3_UBUNTU2204_EXTERNAL_ONLY", "PREMERGE_PHASE": "before",
        }
        binary = executable(Path(__file__).resolve().parents[1], "stage3_premerge_gate")
        def verify(values):
            return subprocess.run([str(binary)], env=values, capture_output=True,
                                  text=True, check=False, timeout=10)
        approved = verify(env)
        self.assertEqual(approved.returncode, 0, approved.stderr)
        self.assertIn("phase=before", approved.stdout)
        for changed in ({"GITHUB_ACTOR": "other"}, {"RUNNER_ENVIRONMENT": "self-hosted"},
                        {"PREMERGE_PHASE": "full"}, {"GITHUB_SHA": "b" * 40},
                        {"OWNER_CONFIRMATION": "unapproved"}):
            with self.subTest(changed=changed):
                self.assertEqual(verify(dict(env, **changed)).returncode, 2)


class CertificateAdapterTests(unittest.TestCase):
    def test_test_only_certificate_adapters_generate_trusted_san_and_expiry(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            issuer = fixtures.authority(root / "trusted")
            cert, key = fixtures.issue(root, issuer, "synthetic", san="localhost")
            self.assertTrue(cert.is_file() and key.is_file())
            certificate = subprocess.run(["openssl", "x509", "-in", str(cert), "-noout", "-text"],
                                         capture_output=True, text=True, check=True, timeout=10)
            self.assertIn("DNS:localhost", certificate.stdout)
            context = fixtures.loopback_context(issuer.parent / "ca.pem")
            self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
            config = root / "hub.ini"
            fixtures.write_config(config, (cert, key))
            self.assertIn("adcs_listen=127.0.0.1:0", config.read_text())


class NativeEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path(__file__).resolve().parent.parent
        cls.executable = cls.root / "build/stage3-tool/stage3"
        if not cls.executable.exists():
            subprocess.run(["bash", "scripts/stage3/build.sh"], cwd=cls.root,
                           check=True, capture_output=True, timeout=180)
        cls.sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=cls.root, text=True).strip()

    def native(self, *arguments, **kwargs):
        return subprocess.run([str(self.executable), *arguments], cwd=self.root,
                              capture_output=True, text=True, timeout=20, **kwargs)

    def test_missing_evidence_produces_fail_closed_report_with_complete_matrix(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            result = self.native("report", "--mode", "pr", "--sha", self.sha, "--run-id", "42",
                                 "--attempt", "1", "--input", str(folder / "missing"),
                                 "--output", str(folder / "result"))
            self.assertEqual(result.returncode, 1, result.stderr)
            report = json.loads((folder / "result/qualification.json").read_text())
            self.assertEqual(report["result"], "FAIL")
            self.assertEqual(set(report["public_checks_out_of_scope"]),
                             {"ncdc", "two-client-public", "tls-public", "exposure"})
            self.assertEqual({(row["category"], row["runner_image"]) for row in report["statuses"]},
                             {(group, os_name) for group in ("offline", "two-client", "tls-fixtures", "sandbox", "stability")
                              for os_name in ("ubuntu-22.04", "ubuntu-24.04", "ubuntu-26.04")})
            self.assertEqual({row["result"] for row in report["statuses"]}, {"BLOCKED"})
            self.assertTrue((folder / "result/SHA256SUMS").is_file())

    def test_report_rejects_wrong_source_identity(self):
        with tempfile.TemporaryDirectory() as work:
            result = self.native("report", "--mode", "extended", "--sha", "a" * 40,
                                 "--run-id", "42", "--attempt", "1",
                                 "--input", work, "--output", str(Path(work) / "out"))
            if self.sha != "a" * 40:
                self.assertEqual(result.returncode, 2)

    def test_unapproved_public_probe_never_connects_to_public_endpoint(self):
        # The entrypoint checks its local checkout first; no network test is invoked.
        if subprocess.run(["git", "diff", "--quiet", "HEAD", "--"], cwd=self.root).returncode:
            self.skipTest("Worktree is intentionally dirty before PR commit")
        with tempfile.TemporaryDirectory() as work:
            output = Path(work) / "out"
            env = {**os.environ, "GITHUB_ACTIONS": "false", "RUNNER_ENVIRONMENT": "local"}
            result = self.native("run", "tls-public", "--sha", self.sha, "--image", "local",
                                 "--output", str(output), env=env)
            self.assertEqual(result.returncode, 1)
            data = json.loads((output / "results.json").read_text())
            self.assertEqual({row["result"] for row in data["results"]}, {"BLOCKED"})

    def test_native_bundle_fails_closed_on_case_failure_and_tampering(self):
        if subprocess.run(["git", "diff", "--quiet", "HEAD", "--"], cwd=self.root).returncode:
            self.skipTest("Worktree is intentionally dirty before PR commit")
        with tempfile.TemporaryDirectory() as work:
            output = Path(work) / "bundle"
            # Exercise CI-style non-local provenance even when run on a laptop.
            run_id, attempt = "424242", "7"
            env = {**os.environ, "GITHUB_RUN_ID": run_id, "GITHUB_RUN_ATTEMPT": attempt}
            result = self.native("run", "sandbox", "--sha", self.sha, "--image", "local",
                                 "--sudo-result", "unavailable", "--output", str(output), env=env)
            self.assertEqual(result.returncode, 1, result.stderr)
            rows = json.loads((output / "results.json").read_text())["results"]
            self.assertEqual([row["result"] for row in rows], ["BLOCKED", "BLOCKED"])
            verify = ("verify", "sandbox", "local", self.sha, run_id, attempt, str(output))
            self.assertEqual(self.native(*verify).returncode, 0)
            (output / "summary.log").write_text("substituted\n")
            self.assertEqual(self.native(*verify).returncode, 2)


class WorkflowTests(unittest.TestCase):
    def test_tls_rotation_bridge_case_has_declared_expectation(self):
        root = Path(__file__).resolve().parent.parent
        definitions = json.loads((root / "scripts/stage3/cases.json").read_text())
        self.assertTrue(definitions["cases"]["tls-fixtures"]["keyp.rotation.accepted"])

    def test_qualification_jobs_execute_native_stage3_on_approved_ubuntu(self):
        workflows = self.root if hasattr(self, "root") else Path(__file__).resolve().parent.parent
        build_script = (workflows / "scripts/stage3/build.sh").read_text()
        self.assertIn("-std=c++20", build_script)
        self.assertNotIn("-std=c++17", build_script)
        for filename in ("debian13-stage3-full-qualification.yml", "public-stage3-qualification.yml"):
            contents = (workflows / ".github/workflows" / filename).read_text()
            self.assertIn("scripts/stage3/build.sh", contents)
            self.assertIn("./build/stage3-tool/stage3", contents)
            self.assertNotIn("python3 -m stage3.run", contents)
            self.assertNotIn("self-hosted", contents)
            self.assertNotIn("systemctl restart", contents)
            self.assertNotIn("persist-credentials: true", contents)
            self.assertIn("if-no-files-found: error", contents)
if __name__ == "__main__":
    unittest.main()
