#!/usr/bin/env python3
"""Root-owned certificate selection for the ADCS and WebAdmin HTTPS listeners."""

import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time


TARGETS = ("hub", "webadmin")
LIVE = Path("/etc/letsencrypt/live")
ARCHIVE = Path("/etc/letsencrypt/archive")
FILES = ("fullchain.pem", "privkey.pem")
CONTROL = Path("/run/dc24h-service/certificates.sock")
ACCOUNT_PID = CONTROL.with_name("account-admin.pid")
DOMAIN = re.compile(r"[a-z0-9][a-z0-9.-]{0,252}", re.ASCII)
LINEAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,254}", re.ASCII)
LIMIT = 128 * 1024
_TRUSTED_OWNER_UID = 0


class CertificateError(ValueError):
    pass


def trusted_directory(directory, *, private=False):
    info = directory.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != _TRUSTED_OWNER_UID or info.st_mode & 0o022
            or private and stat.S_IMODE(info.st_mode) != 0o700):
        raise CertificateError("Unsafe certificate directory")


def private_directory(path):
    path.mkdir(mode=0o700, exist_ok=True)
    trusted_directory(path, private=True)


def read_root_file(path, *, private=False):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(source.fileno())
            mask = 0o077 if private else 0o022
            if not stat.S_ISREG(info.st_mode) or info.st_uid != _TRUSTED_OWNER_UID or info.st_mode & mask:
                raise CertificateError("Unsafe certificate file")
            value = source.read(LIMIT + 1)
            if not value or len(value) > LIMIT:
                raise CertificateError("Invalid certificate file size")
            return value
    except OSError as error:
        raise CertificateError("Cannot read certificate file") from error


def lineage_path(directory):
    path = Path(directory)
    if path.parent != LIVE or not LINEAGE.fullmatch(path.name) or str(path) != directory:
        raise CertificateError("Use a Certbot directory in /etc/letsencrypt/live")
    return path


def certbot_source(chain, key):
    path = Path(chain)
    if path.name != FILES[0] or Path(key) != path.with_name(FILES[1]):
        return None
    try:
        return lineage_path(str(path.parent))
    except CertificateError:
        return None


def certbot_files(directory):
    # Certbot writes numbered files to archive/ and switches the two live symlinks.
    archive = ARCHIVE / directory.name
    for path in (LIVE.parent, LIVE, ARCHIVE, directory, archive):
        trusted_directory(path)
    selected = []
    generations = set()
    for filename in FILES:
        live_file = directory / filename
        info = live_file.lstat()
        if not stat.S_ISLNK(info.st_mode) or info.st_uid != _TRUSTED_OWNER_UID:
            raise CertificateError("Invalid Certbot symlink")
        real_file = Path(os.path.normpath(directory / os.readlink(live_file)))
        version = re.fullmatch(re.escape(Path(filename).stem) + r"([1-9][0-9]*)\.pem", real_file.name)
        if real_file.parent != archive or not version:
            raise CertificateError("Invalid Certbot archive path")
        selected.append(read_root_file(real_file))
        generations.add(version[1])
    if len(generations) != 1:
        raise CertificateError("Certbot certificate and key versions differ")
    return selected


def verify_files(directory, domain, *, public_trust):
    chain, key = (str(directory / name) for name in FILES)
    deadline = time.monotonic() + 2.5

    def openssl(*command):
        return subprocess.run(
            ["/usr/bin/openssl", *command], check=True, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
            env={"PATH": "/usr/bin:/bin", "LANG": "C"},
            timeout=max(0.01, deadline - time.monotonic()),
        ).stdout

    try:
        san = openssl("x509", "-in", chain, "-noout", "-ext", "subjectAltName")
        cert_key = openssl("x509", "-in", chain, "-noout", "-pubkey")
        private_key = openssl("pkey", "-in", key, "-passin", "pass:", "-pubout")
        trust = [] if public_trust else ["-partial_chain", "-trusted", chain]
        openssl("verify", "-purpose", "sslserver", "-verify_hostname", domain,
                *trust, "-untrusted", chain, chain)
    except (OSError, subprocess.SubprocessError) as error:
        raise CertificateError("Certificate validation failed") from error
    if b"DNS:" not in san or not cert_key or cert_key != private_key:
        raise CertificateError("Certificate requires a DNS SAN and a matching key")


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_file(path, contents):
    with path.open("xb") as output:
        os.fchmod(output.fileno(), 0o600)
        output.write(contents)
        output.flush()
        os.fsync(output.fileno())


class CertificateStore:
    def __init__(self, path):
        self.path = path
        self.settings = path / "settings.json"

    def domains(self):
        trusted_directory(self.path, private=True)
        domains = json.loads(read_root_file(self.settings, private=True))
        if (not isinstance(domains, dict) or set(domains) != set(TARGETS) or not domains["hub"]
                or any(name is not None and (not isinstance(name, str) or not DOMAIN.fullmatch(name))
                       for name in domains.values())):
            raise CertificateError("Invalid TLS settings")
        return domains

    def save_domains(self, domains):
        with tempfile.TemporaryDirectory(dir=self.path) as temporary:
            staged = Path(temporary) / "settings.json"
            write_file(staged, json.dumps(domains).encode("ascii") + b"\n")
            os.replace(staged, self.settings)
        sync_directory(self.path)

    def current(self, target):
        return self.path / target / "current"

    def selection(self, target, domain):
        if domain is None:
            return None
        directory = self.path / target
        trusted_directory(directory, private=True)
        current = self.current(target)
        info = current.lstat()
        if not stat.S_ISLNK(info.st_mode) or info.st_uid != _TRUSTED_OWNER_UID:
            raise CertificateError("Invalid current certificate link")
        destination = os.readlink(current)
        if re.fullmatch(r"versions/[a-f0-9]{64}", destination):
            mode = "custom"
            source = current
        else:
            mode = "letsencrypt"
            source = lineage_path(destination)
        return {"domain": domain, "mode": mode, "directory": str(source),
                "staged_directory": str(directory / "staged")}

    def status(self):
        domains = self.domains()
        return {target: self.selection(target, domains[target]) for target in TARGETS}

    def select(self, target, domain, mode, source=""):
        if target not in TARGETS or not isinstance(domain, str) or not DOMAIN.fullmatch(domain):
            raise CertificateError("Invalid certificate target")
        root = self.path / target
        staging = root / "staged"
        versions = root / "versions"
        for directory in (self.path, root, staging, versions):
            private_directory(directory)
        if mode == "letsencrypt":
            live = lineage_path(source)
            files = certbot_files(live)
            link = str(live)
        elif mode == "custom" and not source:
            files = [read_root_file(staging / name, private=(name == FILES[1])) for name in FILES]
            digest = hashlib.sha256(b"\0".join(hashlib.sha256(data).digest() for data in files)).hexdigest()
            link = "versions/" + digest
        else:
            raise CertificateError("Invalid certificate source")
        with tempfile.TemporaryDirectory(dir=root) as temporary:
            incoming = Path(temporary) / "certificate"
            private_directory(incoming)
            for name, contents in zip(FILES, files):
                write_file(incoming / name, contents)
            verify_files(incoming, domain, public_trust=mode == "letsencrypt")
            if mode == "custom":
                previous = root / link
                if os.path.lexists(previous):
                    trusted_directory(previous, private=True)
                    if files != [read_root_file(previous / name, private=True) for name in FILES]:
                        raise CertificateError("Stored certificate differs from its original contents")
                else:
                    sync_directory(incoming)
                    incoming.rename(previous)
                    sync_directory(versions)
            new_link = Path(temporary) / "current"
            new_link.symlink_to(link)
            os.replace(new_link, self.current(target))
            sync_directory(root)

    def import_files(self, target, domain, chain, key, mode):
        live = certbot_source(chain, key) if mode != "custom" else None
        if live:
            self.select(target, domain, "letsencrypt", str(live))
            return
        if mode == "letsencrypt":
            raise CertificateError("Use fullchain.pem and privkey.pem in a Certbot directory")
        staging = self.path / target / "staged"
        for directory in (self.path, staging.parent, staging):
            private_directory(directory)
        incoming = (Path(chain).resolve(strict=True), Path(key).resolve(strict=True))
        files = [read_root_file(path) for path in incoming]
        with tempfile.TemporaryDirectory(dir=staging) as temporary:
            for name, contents in zip(FILES, files):
                staged = Path(temporary) / name
                write_file(staged, contents)
                os.replace(staged, staging / name)
        self.select(target, domain, "custom")


def request(connection, store, account_uid):
    credentials = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    pid, uid, _gid = struct.unpack("3i", credentials)
    if uid != account_uid or pid != int(read_root_file(ACCOUNT_PID, private=True)):
        return {"error": "forbidden"}
    with connection.makefile("rb") as incoming:
        data = incoming.read(512)
    if data == b"status\n":
        return store.status()
    fields = data[:-1].decode("ascii").split(" ", 3) if data.endswith(b"\n") else []
    if len(fields) not in (3, 4) or fields[0] != "select" or fields[1] not in TARGETS:
        return {"error": "invalid_input"}
    _, target, mode, *source = fields
    domain = store.domains()[target]
    if domain is None:
        return {"error": "invalid_input"}
    try:
        store.select(target, domain, mode, source[0] if source else "")
    except (CertificateError, FileNotFoundError):
        return {"error": "invalid_certificate"}
    return store.status()


def serve(store, uid, gid):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(CONTROL))
        os.chown(CONTROL, 0, gid)
        CONTROL.chmod(0o660)
        listener.listen(4)
        while True:
            connection, _ = listener.accept()
            with connection:
                connection.settimeout(1.0)
                try:
                    try:
                        result = request(connection, store, uid)
                    except (UnicodeError, ValueError, OSError):
                        result = {"error": "unavailable"}
                    connection.sendall(json.dumps(result, separators=(",", ":")).encode("ascii") + b"\n")
                except OSError:
                    continue


if __name__ == "__main__":
    serve(CertificateStore(Path(sys.argv[1])), int(sys.argv[2]), int(sys.argv[3]))
