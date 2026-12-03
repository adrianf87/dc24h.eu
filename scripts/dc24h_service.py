#!/usr/bin/env python3
"""Supervise the dc24h.eu processes and prepare their private runtime files."""

from __future__ import annotations

from dataclasses import dataclass
import http.client
import json
import os
from pathlib import Path
import pwd
import signal
import socket
import stat
import subprocess
import sys
import time


UNIT = "dc24h.eu.service"
SPLIT_UNITS = ("dc24h-stage3-adcs.service", "dc24h-stage4-auth.service",
               "dc24h-stage4-bridge.service", "dc24h-stage4-webadmin.service")
MANAGED_UNITS = (UNIT, *SPLIT_UNITS)
RUNTIME = Path("/run")
AUTH_PID = RUNTIME / "dc24h-service/account-admin.pid"
INSTALL = Path("/opt/dc24h")
BASE_ENV = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}


def units_for_release(source):
    # The browser installer can also select older reviewed checkouts.
    if (source / "config" / f"{UNIT}.example").is_file():
        return (UNIT,)
    return SPLIT_UNITS


@dataclass(frozen=True)
class Program:
    name: str
    command: list[str]
    directory: Path
    env: dict[str, str]


def private_runtime(path, uid, gid, mode, credentials=None):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (0, 0, 0o700):
            raise RuntimeError(f"Unexpected owner or mode for {path.name}")
        for credential in credentials or ():
            source = Path(os.environ["CREDENTIALS_DIRECTORY"]) / credential
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            with os.fdopen(os.open(credential, flags, 0o400, dir_fd=fd), "wb") as target:
                target.write(source.read_bytes())
                os.fchown(target.fileno(), uid, gid)
        os.fchmod(fd, mode)
        os.fchown(fd, uid, gid)
    finally:
        os.close(fd)


def unprivileged(uid, gid, command, bind_low_port=False):
    caps = "-all,+net_bind_service" if bind_low_port else "-all"
    return ["/usr/bin/setpriv", f"--reuid={uid}", f"--regid={gid}", "--clear-groups",
            "--no-new-privs", "--bounding-set=" + caps, "--inh-caps=" + caps,
            "--ambient-caps=" + caps, "--", *command]


def prepare_programs():
    hub = pwd.getpwnam("dc24h-stage3")
    web = pwd.getpwnam("dc24h-webadmin")
    if min(hub.pw_uid, hub.pw_gid, web.pw_uid, web.pw_gid) == 0 or (
            hub.pw_uid == web.pw_uid or hub.pw_gid == web.pw_gid):
        raise RuntimeError("Invalid dc24h service accounts")
    web_runtime = RUNTIME / "dc24h-webadmin-runtime"
    private_runtime(RUNTIME / "dc24h-stage3-api", hub.pw_uid, hub.pw_gid, 0o700,
                    ("adcs-chain.pem", "adcs-key.pem"))
    private_runtime(RUNTIME / "dc24h-stage4-auth", hub.pw_uid, hub.pw_gid, 0o700)
    private_runtime(RUNTIME / "dc24h-stage4-bridge", hub.pw_uid, web.pw_gid, 0o750)
    private_runtime(web_runtime, web.pw_uid, web.pw_gid, 0o700, ("stage4-runtime.json",))
    home = os.environ.get("DC24H_HUB_HOME")
    data_env = {**BASE_ENV, "DC24H_HUB_HOME": home} if home else BASE_ENV
    hub_directory = Path(home) / "hub" if home else Path("/etc/dc24h-stage3")
    auth_directory = Path(home) / "webadmin/auth" if home else Path("/var/lib/dc24h-stage4-auth")
    hub_env = {**BASE_ENV, "HOME": home or hub.pw_dir,
               "DC24H_WEBADMIN_AUTH_SOCKET": str(RUNTIME / "dc24h-stage4-auth/api.sock"),
               "DC24H_WEBADMIN_AUTH_TOKEN_FILE": str(auth_directory / "api.token")}
    if home:
        hub_env["DC24H_CONNECTION_LOG"] = str(Path(home) / "logs/connections.jsonl")
    hub_env.update({name: os.environ[name] for name in (
        "DC24H_TLS_RELOAD_HOSTNAME", "DC24H_STAGE4_PRIVATE_AUTH_ACK") if name in os.environ})
    web_env = {**data_env, "HOME": str(Path(home) / "webadmin") if home else web.pw_dir,
               "CREDENTIALS_DIRECTORY": str(web_runtime),
               "DC24H_STAGE4_BRIDGE_SOCKET": str(RUNTIME / "dc24h-stage4-bridge/bridge.sock"),
               "DC24H_STAGE4_REQUIRE_HUB": "1",
               "DC24H_STAGE4_ORIGIN": os.environ["DC24H_STAGE4_ORIGIN"],
               "DC24H_STAGE4_STARTUP_ACK": os.environ["DC24H_STAGE4_STARTUP_ACK"]}
    programs = (
        Program("hub", unprivileged(hub.pw_uid, hub.pw_gid, [str(INSTALL / "bin/dc24h"), "--config",
            str(hub_directory / "dc24h.ini")], os.environ.get("DC24H_HUB_BIND_LOW_PORT") == "yes"),
            hub_directory if home else INSTALL, hub_env),
        Program("account-admin", unprivileged(hub.pw_uid, hub.pw_gid,
            [str(INSTALL / "bin/dc24h-account-admin"), "--config", str(auth_directory / "auth.ini"),
             "--stage4-serving"]), INSTALL, BASE_ENV),
        Program("bridge", unprivileged(hub.pw_uid, web.pw_gid,
            ["/usr/bin/python3", "-I", str(INSTALL / "scripts/stage4_webadmin_bridge.py")]), INSTALL, data_env),
        Program("WebAdmin", ["/usr/bin/prlimit", "--nofile=4096:4096", "--nproc=96:96", "--",
            *unprivileged(web.pw_uid, web.pw_gid, [str(INSTALL / "node24/bin/node"),
                          str(INSTALL / "webadmin/dist/public-main.mjs")])], INSTALL / "webadmin", web_env),
    )
    if os.environ.get("DC24H_MANAGED_CERTIFICATES") != "yes":
        return programs
    if not home:
        raise RuntimeError("Managed certificates require a hub home")
    private_runtime(AUTH_PID.parent, 0, hub.pw_gid, 0o710)
    certificates = Program("certificates", ["/usr/bin/python3", "-I", str(INSTALL / "scripts/dc24h_certificates.py"),
                           str(Path(home) / "ssl"), str(hub.pw_uid), str(hub.pw_gid)], INSTALL, BASE_ENV)
    return (*programs[:-1], certificates, programs[-1])


def notify(message):
    address = os.environ["NOTIFY_SOCKET"]
    if address.startswith("@"):
        address = "\0" + address[1:]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sender:
        sender.sendto(message.encode("ascii"), address)


def bridge_ready():
    try:
        mode = (RUNTIME / "dc24h-stage4-bridge/bridge.sock").lstat().st_mode
        return stat.S_ISSOCK(mode) and stat.S_IMODE(mode) == 0o660
    except FileNotFoundError:
        return False


def webadmin_ready():
    connection = http.client.HTTPConnection("127.0.0.1", 4278, timeout=1)
    try:
        connection.request("GET", "/stage4/v1/challenge", headers={"X-DC24H-Stage4-IP": "127.0.0.1"})
        reply = connection.getresponse()
        data = json.loads(reply.read(8192)) if reply.status == 200 else None
        return isinstance(data, dict) and data.get("schema") == 1
    except (OSError, http.client.HTTPException, ValueError):
        return False
    finally:
        connection.close()


def stop_children(children):
    for _, child in reversed(children):
        child.terminate()
    deadline = time.monotonic() + 15
    for _, child in reversed(children):
        try:
            child.wait(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()


def supervise(programs):
    stopping = False

    def request_stop(*_):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)
    children = []
    deadline = time.monotonic() + 45

    def check_children():
        for name, child in children:
            # Keep the PID reserved until the TLS control marker is removed.
            if os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT):
                raise RuntimeError(f"{name} exited")

    def wait_for(probe, error):
        while not stopping:
            check_children()
            if probe():
                return True
            if time.monotonic() >= deadline:
                raise RuntimeError(error)
            time.sleep(0.1)
        return False

    try:
        for program in programs:
            if stopping:
                return
            if program.name == "WebAdmin" and not wait_for(bridge_ready, "Account bridge did not bind"):
                return
            env = program.env
            if program.name == "account-admin":
                hub = next(child for name, child in children if name == "hub")
                env = {**env, "DC24H_WEBADMIN_HUB_PID": str(hub.pid)}
            child = subprocess.Popen(program.command, cwd=program.directory, env=env)
            children.append((program.name, child))
            if program.name == "account-admin":
                with AUTH_PID.open("x", encoding="ascii") as record:
                    record.write(f"{child.pid}\n")

        if not wait_for(webadmin_ready, "Hub and WebAdmin did not become ready"):
            return
        notify("READY=1\nSTATUS=Hub and WebAdmin ready")
        while not stopping:
            check_children()
            time.sleep(0.1)
    finally:
        AUTH_PID.unlink(missing_ok=True)
        stop_children(children)


def main():
    if os.geteuid() != 0 or not os.environ.get("NOTIFY_SOCKET"):
        return 2
    try:
        supervise(prepare_programs())
        return 0
    except (KeyError, OSError, RuntimeError) as error:
        print(f"dc24h.eu service failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
