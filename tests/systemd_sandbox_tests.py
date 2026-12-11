#!/usr/bin/env python3
"""Check the example systemd unit and run the hub under those restrictions."""

import grp
import hashlib
import os
from pathlib import Path
import platform
import pwd
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

REQUIRE_SYSTEMD_HOST = (os.environ.get("DC24H_REQUIRE_SYSTEMD_HOST") == "1" or
                        "--require-systemd-host" in sys.argv)
if "--require-systemd-host" in sys.argv:
    sys.argv.remove("--require-systemd-host")
BINARY, SERVICE, SYSUSERS = sys.argv[1:4]
del sys.argv[1:4]

SANDBOX_KEYS = (
    "UMask", "NoNewPrivileges", "PrivateTmp", "PrivateDevices", "ProtectSystem", "ProtectHome",
    "ProtectKernelTunables", "ProtectKernelModules", "ProtectKernelLogs", "ProtectControlGroups",
    "ProtectClock", "ProtectHostname", "ProtectProc", "ProcSubset", "RestrictAddressFamilies",
    "RestrictNamespaces", "RestrictRealtime", "RestrictSUIDSGID", "LockPersonality",
    "MemoryDenyWriteExecute", "SystemCallArchitectures", "CapabilityBoundingSet",
    "AmbientCapabilities", "SystemCallFilter", "SystemCallErrorNumber",
)
REQUIRED = {
    "Type": "simple",
    "User": "dc24h",
    "Group": "dc24h",
    "UMask": "0077",
    "WorkingDirectory": "/var/lib/dc24h",
    "ExecStart": "/usr/local/bin/dc24h --config /etc/dc24h/dc24h.ini",
    "StandardError": "journal",
    "Restart": "on-failure",
    "RestartSec": "3",
    "TimeoutStopSec": "20",
    "KillMode": "mixed",
    "KillSignal": "SIGTERM",
    "NoNewPrivileges": "yes",
    "PrivateTmp": "yes",
    "PrivateDevices": "yes",
    "ProtectSystem": "strict",
    "ProtectHome": "yes",
    "ProtectKernelTunables": "yes",
    "ProtectKernelModules": "yes",
    "ProtectKernelLogs": "yes",
    "ProtectControlGroups": "yes",
    "ProtectClock": "yes",
    "ProtectHostname": "yes",
    "ProtectProc": "invisible",
    "ProcSubset": "pid",
    "RestrictAddressFamilies": "AF_UNIX AF_INET AF_INET6",
    "RestrictNamespaces": "yes",
    "RestrictRealtime": "yes",
    "RestrictSUIDSGID": "yes",
    "LockPersonality": "yes",
    "MemoryDenyWriteExecute": "yes",
    "SystemCallArchitectures": "native",
    "CapabilityBoundingSet": "",
    "AmbientCapabilities": "",
    "SystemCallFilter": "@system-service",
    "SystemCallErrorNumber": "EPERM",
    "StateDirectory": "dc24h",
    "StateDirectoryMode": "0700",
    "RuntimeDirectory": "dc24h",
    "RuntimeDirectoryMode": "0700",
    "LogsDirectory": "dc24h",
    "LogsDirectoryMode": "0750",
    "ConfigurationDirectory": "dc24h",
    "ConfigurationDirectoryMode": "0755",
}
FORBIDDEN = (
    "User=root", "Group=root", "DynamicUser=", "Type=forking", "ExecStart=+", "sh -c", "bash ",
    "sudo ", "AF_PACKET", "AF_NETLINK", "AF_BLUETOOTH", "AmbientCapabilities=CAP",
    "CapabilityBoundingSet=CAP", "NoNewPrivileges=no", "PrivateTmp=no", "ProtectHome=no",
    "ProtectSystem=no", "ProtectSystem=false", "MemoryDenyWriteExecute=no",
)


def sections(text):
    found = {}
    section = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            found.setdefault(section, {})
            continue
        if section is None or "=" not in line:
            raise AssertionError("invalid unit line: " + line)
        key, value = line.split("=", 1)
        found[section][key.strip()] = value.strip()
    return found


def problems(text):
    errors = []
    if "\ufffd" in text or text.startswith("\ufeff"):
        errors.append("encoding")
    try:
        parsed = sections(text)
    except AssertionError as error:
        return [str(error)]
    service = parsed.get("Service", {})
    unit = parsed.get("Unit", {})
    for key, value in REQUIRED.items():
        if service.get(key) != value:
            errors.append(f"{key}={service.get(key)!r}")
    if unit.get("StartLimitIntervalSec") != "60" or unit.get("StartLimitBurst") != "5":
        errors.append("start limit")
    if (unit.get("Conflicts") != "dc24h-twilight.service" or
            unit.get("After") != "dc24h-twilight.service network-online.target" or
            unit.get("AssertPathExists") != "/etc/dc24h/dc24h-unit-migration-approved"):
        errors.append("old/new systemd migration guard")
    if parsed.get("Install", {}).get("WantedBy") != "multi-user.target":
        errors.append("install target")
    for phrase in FORBIDDEN:
        if phrase in text:
            errors.append("forbidden " + phrase)
    families = set(service.get("RestrictAddressFamilies", "").split())
    if families != {"AF_UNIX", "AF_INET", "AF_INET6"}:
        errors.append("address families")
    return errors


def host_tool_prefix():
    if (os.environ.get("GITHUB_ACTIONS") == "true" and
            os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted" and
            platform.freedesktop_os_release().get("ID") == "ubuntu" and shutil.which("sudo") and
            subprocess.run(["sudo", "-n", "id", "-u"], capture_output=True, timeout=10).stdout.strip() == b"0"):
        return ["sudo", "-n", "--"]
    if os.geteuid() == 0 and os.environ.get("GITHUB_ACTIONS") != "true":
        return []
    return None


def run(command, check=True, timeout=15):
    result = subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    if check and result.returncode != 0:
        raise AssertionError(f"{command} -> {result.returncode}\n{result.stdout}\n{result.stderr}")
    return result


class SystemdSandboxTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.host_tools = host_tool_prefix()
        if REQUIRE_SYSTEMD_HOST:
            if cls.host_tools is None or (os.geteuid() == 0 and os.environ.get("GITHUB_ACTIONS") == "true"):
                raise AssertionError("Required systemd-host test needs an unprivileged runner with sudo")
            manager = subprocess.run(
                ["systemctl", "show", "-p", "Version", "--value"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=15,
            )
            if manager.returncode != 0 or not manager.stdout.strip():
                raise AssertionError("Required systemd manager unavailable; container skip is not a pass")
        cls.text = Path(SERVICE).read_text(encoding="utf-8")
        cls.parsed = sections(cls.text)
        cls.account = pwd.getpwnam("nobody")
        cls.group = grp.getgrgid(cls.account.pw_gid).gr_name

    def test_shipped_directives(self):
        self.assertEqual(problems(self.text), [])
        weakened = self.text.replace("User=dc24h", "User=root", 1)
        self.assertTrue(problems(weakened))
        self.assertIn("old/new systemd migration guard",
                      problems(self.text.replace("Conflicts=dc24h-twilight.service", "", 1)))
        self.assertIn("old/new systemd migration guard",
                      problems(self.text.replace("AssertPathExists=/etc/dc24h/dc24h-unit-migration-approved", "", 1)))
        self.assertFalse(any(line.startswith("dc24h:") for line in Path("/etc/passwd").read_text(encoding="utf-8").splitlines()))
        self.assertFalse(Path("/etc/systemd/system/dc24h.service").exists())
        self.assertFalse(Path("/etc/systemd/system/dc24h-twilight.service").exists())

    def test_verify_and_private_sysusers(self):
        with tempfile.TemporaryDirectory(prefix="dc24h-systemd-") as folder:
            root = Path(folder)
            unit = root / "dc24h.service"
            command = self.parsed["Service"]["ExecStart"].split(" ", 1)[1]
            unit.write_text(self.text.replace(
                "ExecStart=/usr/local/bin/dc24h ", f"ExecStart={BINARY} ", 1), encoding="utf-8")
            self.assertIn(command, unit.read_text(encoding="utf-8"))
            # System-mode verification reads paths that older Ubuntu
            # releases restrict to root. The verifier never starts the unit.
            verify = ["systemd-analyze", "--man=no", "--generators=no", "verify", str(unit)]
            verified = run([*(self.host_tools or []), *verify], check=False)
            self.assertEqual(verified.returncode, 0, verified.stderr)
            self.assertNotIn("Failed", verified.stderr)
            private = root / "root"
            (private / "etc").mkdir(parents=True)
            shutil.copy("/etc/passwd", private / "etc" / "passwd")
            shutil.copy("/etc/group", private / "etc" / "group")
            before = hashlib.sha256(Path("/etc/passwd").read_bytes()).hexdigest()
            spec = Path(SYSUSERS).read_text(encoding="utf-8").strip()
            self.assertEqual(spec.splitlines()[-1], 'u dc24h - "dc24h hub" /var/lib/dc24h /usr/sbin/nologin')
            run(["systemd-sysusers", f"--root={private}", SYSUSERS])
            self.assertEqual(hashlib.sha256(Path("/etc/passwd").read_bytes()).hexdigest(), before)
            row = next(line.split(":") for line in (private / "etc" / "passwd").read_text(encoding="utf-8").splitlines()
                       if line.startswith("dc24h:"))
            self.assertNotEqual(row[2], "0")
            self.assertEqual(row[5], "/var/lib/dc24h")
            self.assertTrue(row[6].endswith("nologin"))
            self.assertFalse(any(line.startswith("dc24h:") for line in Path("/etc/passwd").read_text(encoding="utf-8").splitlines()))

    def host(self, command, **kwargs):
        return run([*self.host_tools, *command], **kwargs)

    def assert_host_path_absent(self, path):
        # Match the exact fixture entry, including a dangling symlink.
        # An inaccessible parent makes find fail instead of looking empty.
        result = self.host(["find", str(path.parent), "-mindepth", "1", "-maxdepth", "1",
                            "-name", path.name, "-print", "-quit"], check=False)
        self.assertEqual(result.returncode, 0, f"Could not verify fixture path {path}: {result.stderr}")
        self.assertEqual(result.stdout, "", f"Unexpected fixture path: {path}")

    def test_protected_path_check_uses_unprivileged_runner_host_tools(self):
        path = Path("/root/dc24h-write-test")
        with mock.patch.object(self, "host_tools", ["sudo", "-n", "--"]), \
                mock.patch.object(Path, "exists", side_effect=PermissionError), \
                mock.patch(f"{__name__}.run") as invoke:
            invoke.return_value = subprocess.CompletedProcess([], 0, "", "")
            self.assert_host_path_absent(path)
            invoke.assert_called_once_with(
                ["sudo", "-n", "--", "find", "/root", "-mindepth", "1", "-maxdepth", "1",
                 "-name", path.name, "-print", "-quit"], check=False)
            invoke.return_value = subprocess.CompletedProcess([], 0, f"{path}\n", "")
            with self.assertRaisesRegex(AssertionError, "Unexpected fixture path"):
                self.assert_host_path_absent(path)
            invoke.return_value = subprocess.CompletedProcess([], 1, "", "Permission denied")
            with self.assertRaisesRegex(AssertionError, "Could not verify fixture path.*Permission denied"):
                self.assert_host_path_absent(path)

    def test_renamed_unit_conflict_and_rollback(self):
        if not REQUIRE_SYSTEMD_HOST or self.host_tools is None:
            self.skipTest("Unit migration runs on disposable GitHub-hosted systemd")
        name = "dc24h-migration-" + secrets.token_hex(8)
        old = name + "-old.service"
        new = name + "-new.service"
        old_path = Path("/run/systemd/system") / old
        new_path = Path("/run/systemd/system") / new
        marker = Path("/run") / (name + ".approved")
        with tempfile.TemporaryDirectory(prefix="dc24h-systemd-migration-") as directory:
            defs = Path(directory)
            plain = ("[Service]\nType=exec\nExecStart=/usr/bin/sleep 60\n"
                     "PrivateNetwork=yes\nNoNewPrivileges=yes\n")
            (defs / old).write_text(plain, encoding="ascii")
            settings = self.parsed["Unit"]
            conflict = settings["Conflicts"].replace("dc24h-twilight.service", old)
            after = settings["After"].replace("dc24h-twilight.service", old)
            (defs / new).write_text(f"[Unit]\nConflicts={conflict}\nAfter={after}\n"
                                    f"AssertPathExists={marker}\n{plain}", encoding="ascii")
            installed = []
            approved = False
            try:
                for path in (new_path, old_path):
                    self.assert_host_path_absent(path)
                    self.host(["install", "-m", "0644", str(defs / path.name), str(path)])
                    installed.append(path)
                self.assert_host_path_absent(marker)
                self.host(["systemctl", "daemon-reload"])
                refused = self.host(["systemctl", "start", new], check=False)
                self.assertNotEqual(refused.returncode, 0)
                self.assertEqual(run(["systemctl", "show", "-p", "MainPID", "--value", new]).stdout.strip(), "0")

                self.host(["systemctl", "start", old])
                self.host(["install", "-m", "0600", "/dev/null", str(marker)])
                approved = True
                self.host(["systemctl", "start", new])
                self.assertEqual(run(["systemctl", "is-active", new]).stdout.strip(), "active")
                self.assertEqual(run(["systemctl", "show", "-p", "MainPID", "--value", old]).stdout.strip(), "0")

                self.host(["systemctl", "stop", new])
                self.host(["rm", "--", str(marker)])
                approved = False
                self.host(["systemctl", "start", old])
                self.assertEqual(run(["systemctl", "is-active", old]).stdout.strip(), "active")
                self.assertEqual(run(["systemctl", "show", "-p", "MainPID", "--value", new]).stdout.strip(), "0")
            finally:
                if approved:
                    self.host(["rm", "-f", "--", str(marker)])
                if installed:
                    self.host(["systemctl", "stop", *[path.name for path in installed]], check=False)
                    self.host(["systemctl", "reset-failed", *[path.name for path in installed]], check=False)
                    self.host(["rm", "-f", "--", *map(str, installed)])
                    self.host(["systemctl", "daemon-reload"])

    def sandbox_properties(self, runtime):
        self.assertEqual(problems(self.text), [])
        service = self.parsed["Service"]
        properties = [f"-p{key}={service[key]}" for key in SANDBOX_KEYS]
        properties.extend([
            f"-pUser={self.account.pw_name}",
            f"-pGroup={self.group}",
            f"-pRuntimeDirectory={runtime}",
            f"-pRuntimeDirectoryMode={service['RuntimeDirectoryMode']}",
            "-pWorkingDirectory=/var/lib/" + runtime,
        ])
        return properties

    def test_hub_under_sandbox(self):
        if os.environ.get("DC24H_SANITIZER") in {"address", "thread"}:
            self.skipTest("MemoryDenyWriteExecute blocks this sanitizer runtime; the shipped unit is unchanged")
        if self.host_tools is None:
            self.skipTest("systemd sandbox requires an isolated Ubuntu runner with sudo")
        name = "dc24h-sandbox-" + secrets.token_hex(4)
        stage = Path("/var/lib") / name
        unit = name + ".service"
        token = secrets.token_hex(32)
        try:
            self.host(["install", "-d", "-m", "0755", str(stage)])
            self.host(["install", "-m", "0755", BINARY, str(stage / "dc24h")])
            token_path = stage / "admin.token"
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 0))
                port = probe.getsockname()[1]
            with tempfile.TemporaryDirectory(prefix="dc24h-sandbox-files-") as private:
                token_source = Path(private) / "admin.token"
                token_source.write_text(token + "\n", encoding="utf-8")
                token_source.chmod(0o600)
                self.host(["install", "-m", "0600", "-o", self.account.pw_name,
                           "-g", self.group, str(token_source), str(token_path)])
                config = Path(private) / "hub.ini"
                config.write_text(
                    "[network]\nlisten=127.0.0.1:%d\n[api]\nenabled=on\nsocket=/run/%s/admin.sock\ntoken_file=%s\n"
                    % (port, name, token_path), encoding="utf-8")
                self.host(["install", "-m", "0644", str(config), str(stage / "hub.ini")])
            stop_policy = [f"-p{key}={self.parsed['Service'][key]}" for key in ("TimeoutStopSec", "KillMode", "KillSignal", "StandardError")]
            self.host(["systemd-run", "--unit=" + name, "--collect", *self.sandbox_properties(name), *stop_policy,
                       str(stage / "dc24h"), "--config", str(stage / "hub.ini")])
            deadline = time.monotonic() + 5
            log = ""
            while time.monotonic() < deadline:
                log = self.host(["journalctl", "-u", unit, "--no-pager", "-o", "cat"], check=False).stdout
                if "Network listening on" in log and "Local API listening" in log:
                    break
                time.sleep(0.05)
            else:
                self.fail(log)
            self.assertNotIn(token, log)
            match = re.search(r"Network listening on 127\.0\.0\.1:(\d+)", log)
            self.assertIsNotNone(match)
            with socket.create_connection(("127.0.0.1", int(match.group(1))), 2):
                pass
            socket_path = Path("/run") / name / "admin.sock"
            parent = socket_path.parent.stat()
            info = self.host(["stat", "--format=%F:%a:%u", str(socket_path)]).stdout.strip()
            self.assertEqual(stat.S_IMODE(parent.st_mode), 0o700)
            self.assertEqual(parent.st_uid, self.account.pw_uid)
            self.assertEqual(info, f"socket:600:{self.account.pw_uid}")
            pid = run(["systemctl", "show", "-p", "MainPID", "--value", unit]).stdout.strip()
            status = Path("/proc", pid, "status").read_text(encoding="utf-8")
            self.assertIn("NoNewPrivs:\t1", status)
            self.assertIn("CapEff:\t0000000000000000", status)
            self.assertIn("CapBnd:\t0000000000000000", status)
            self.assertEqual(run(["ps", "-o", "user=", "-p", pid]).stdout.strip(), self.account.pw_name)
            children = Path("/proc", pid, "task", pid, "children").read_text(encoding="ascii").split()
            self.assertEqual(len(children), 1, children)
            self.host(["kill", "-STOP", children[0]])
            start = time.monotonic()
            self.host(["systemctl", "stop", unit], timeout=6)
            self.assertLess(time.monotonic() - start, 5)
            self.assertFalse(Path("/proc", children[0]).exists(), "stalled log writer survived the unit stop")
            shown = run(["systemctl", "show", "-p", "ExecMainStatus", "-p", "Result", unit]).stdout
            self.assertIn("ExecMainStatus=0", shown)
            self.assertIn("Result=success", shown)
        finally:
            self.host(["systemctl", "stop", unit], check=False)
            self.host(["rm", "-rf", "--", str(stage), str(Path("/run") / name)])

    def test_sandbox_rejects_host_writes(self):
        if self.host_tools is None:
            self.skipTest("systemd sandbox requires an isolated Ubuntu runner with sudo")
        name = "dc24h-write-" + secrets.token_hex(4)
        state = Path("/var/lib") / name
        runtime = Path("/run") / name
        probes = [Path("/etc") / name, Path("/usr") / name, Path("/root") / name]
        fixture_paths = (state, runtime, *probes)
        for path in fixture_paths:
            self.assert_host_path_absent(path)
        try:
            properties = [item for item in self.sandbox_properties(name) if not item.startswith("-pWorkingDirectory")]
            properties.append(f"-pStateDirectory={name}")
            properties.append("-pStateDirectoryMode=" + self.parsed["Service"]["StateDirectoryMode"])
            for path in probes:
                result = self.host(["systemd-run", "--quiet", "--wait", "--collect", "--pipe", *properties,
                              "/usr/bin/touch", str(path)], check=False)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assert_host_path_absent(path)
            allowed = self.host(["systemd-run", "--quiet", "--wait", "--collect", "--pipe", *properties,
                           "/usr/bin/touch", str(state / "ok")], check=False)
            self.assertEqual(allowed.returncode, 0, allowed.stderr)
            created = self.host(["stat", "--format=%u:%a", str(state / "ok")]).stdout.strip()
            self.assertEqual(created, f"{self.account.pw_uid}:600")
            state_mode = self.host(["stat", "--format=%a", str(state)]).stdout.strip()
            self.assertEqual(state_mode, "700")
            runtime_write = self.host(["systemd-run", "--quiet", "--wait", "--collect", "--pipe", *properties,
                                 "/usr/bin/touch", str(runtime / "ok")], check=False)
            self.assertEqual(runtime_write.returncode, 0, runtime_write.stderr)
        finally:
            self.host(["rm", "-rf", "--", *map(str, fixture_paths)])
            for path in fixture_paths:
                self.assert_host_path_absent(path)


if __name__ == "__main__":
    unittest.main()
