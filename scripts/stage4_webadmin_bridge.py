#!/usr/bin/env python3
"""Narrow Stage IV Unix bridge. Never exposes the serving hub token to Node.

This process runs as the *hub* UID but with the WebAdmin primary group. The
kernel peer UID check admits only the separate WebAdmin service account.
The existing C++ API retains its same-UID, mode-0600 security boundary.
"""

import gzip
import http.client
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import socket
import socketserver
import stat
import struct
import sys
import tarfile
import tempfile
import threading
import time
import zlib
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlencode


BRIDGE_SOCKET = Path("/run/dc24h-stage4-bridge/bridge.sock")
AUTH_SOCKET = Path("/run/dc24h-stage4-auth/api.sock")
LIVE_SOCKET = Path("/run/dc24h-stage3-api/hub.sock")
HUB_HOME = os.environ.get("DC24H_HUB_HOME")
AUTH_TOKEN = Path(HUB_HOME) / "webadmin/auth/api.token" if HUB_HOME else Path("/var/lib/dc24h-stage4-auth/api.token")
LIVE_TOKEN = Path(HUB_HOME) / "hub/state/api.token" if HUB_HOME else Path("/var/lib/dc24h-stage3/api.token")
LIVE_ROUTES = {
    "/api/v1/stage4/hub/health": "/api/v1/health",
    "/api/v1/stage4/hub/ready": "/api/v1/ready",
    "/api/v1/stage4/hub/status": "/api/v1/status",
    "/api/v1/stage4/hub/users": "/api/v1/users",
}
LIVE_POST_ROUTES = {
    "/api/v1/stage4/hub/kick": "/api/v1/stage4/kick",
    "/api/v1/stage4/hub/name": "/api/v1/stage4/hub/name",
    "/api/v1/stage4/hub/profile": "/api/v1/stage4/hub/profile",
    "/api/v1/stage4/hub/share-limits": "/api/v1/stage4/hub/share-limits",
    "/api/v1/stage4/hub/user-limits": "/api/v1/stage4/hub/user-limits",
    "/api/v1/stage4/hublist": "/api/v1/stage4/hublist",
    "/api/v1/stage4/hublist/status": "/api/v1/stage4/hublist/status",
    "/api/v1/stage4/hublist/entry": "/api/v1/stage4/hublist/entry",
    "/api/v1/stage4/hublist/limit": "/api/v1/stage4/hublist/limit",
}
ROUTES = {("POST", "/api/v1/admin/access"),
          ("POST", "/api/v1/stage4/admin"),
          ("POST", "/api/v1/stage4/tls/renewal"),
          ("GET", "/api/v1/management"),
          ("GET", "/api/v1/status"),
          ("GET", "/api/v1/stage4/identity-summary")}
GRANT_HEADERS = ("X-DC24H-Admin-Grant", "X-DC24H-Session", "X-DC24H-Csrf")
MAXMIND_ROUTE = "/api/v1/stage4/hub/maxminddb"
MAXMIND_UPLOAD_BYTES = 128 * 1024 * 1024
MAXMIND_UPLOAD_SECONDS = 180
MAXMIND_EDITIONS = (("ASN", 48 << 20), ("City", 128 << 20), ("Country", 24 << 20))
MAXMIND_LENGTHS = struct.Struct("!III")
MAXMIND_GENERATION = re.compile(r"set-[0-9a-f]{32}")
COPY_BYTES = 64 * 1024


class MaxMindError(Exception):
    def __init__(self, status, code):
        super().__init__(code)
        self.status = status
        self.code = code


class BoundedArchive:
    def __init__(self, source, remaining, reject_overflow=False):
        self.source = source
        self.remaining = remaining
        self.reject_overflow = reject_overflow

    def read(self, size):
        # A gzip reader must see EOF at the frame boundary, while a tar reader
        # must reject even one byte beyond the decompressed limit.
        limit = self.remaining + int(self.reject_overflow)
        data = self.source.read(limit if size < 0 else min(size, limit))
        self.remaining -= len(data)
        if self.remaining < 0:
            raise ValueError("Uncompressed archive is too large")
        return data


def extract_maxmind_database(source, length, edition, limit, destination):
    filename = edition + ".mmdb"
    compressed = BoundedArchive(source, length)
    with gzip.GzipFile(fileobj=compressed) as gzip_file:
        contents = BoundedArchive(gzip_file, limit, reject_overflow=True)
        with tarfile.open(fileobj=contents, mode="r|") as archive:
            found = False
            for index, member in enumerate(archive):
                name = member.name.removeprefix("./")
                if index >= 32:
                    raise ValueError("Too many archive members")
                if name in ("", ".") and member.isdir():
                    continue
                if (len(name) > 200 or
                        not all(re.fullmatch(r"[a-zA-Z0-9_.-]+", part) and part not in (".", "..")
                                for part in name.split("/")) or
                        not (member.isdir() or member.type in (tarfile.REGTYPE, tarfile.AREGTYPE)) or
                        member.sparse is not None or not 0 <= member.size <= limit):
                    raise ValueError("Unexpected archive member")
                if not name.lower().endswith(".mmdb"):
                    continue
                if found or name.rsplit("/", 1)[-1] != filename or not member.isfile() or not member.size:
                    raise ValueError("Unexpected MMDB file")
                with archive.extractfile(member) as data, open(destination, "xb", opener=private_file) as installed:
                    shutil.copyfileobj(data, installed, COPY_BYTES)
                    installed.flush()
                    os.fsync(installed.fileno())
                found = True
        # Consume the gzip trailer, including CRC validation.
        while contents.read(COPY_BYTES):
            pass
        if not found or compressed.remaining:
            raise ValueError("Incomplete MaxMind archive")


def private_file(path, flags):
    return os.open(path, flags, 0o600)


def maxmind_database_details(path, edition, limit):
    import maxminddb

    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or
            info.st_mode & 0o077 or not 0 < info.st_size <= limit):
        raise ValueError("Invalid MMDB file")
    try:
        with maxminddb.open_database(str(path)) as database:
            metadata = database.metadata()
            if (metadata.database_type != edition or metadata.binary_format_major_version != 2 or
                    metadata.ip_version not in (4, 6) or not 0 < metadata.build_epoch <= 253402300799):
                raise ValueError("Invalid MMDB metadata")
            database.get("0.0.0.0")
            if metadata.ip_version == 6:
                database.get("::")
            return {"edition": edition, "build_epoch": metadata.build_epoch, "size": info.st_size}
    except maxminddb.InvalidDatabaseError as error:
        raise ValueError("Unreadable MMDB file") from error


def current_maxmind_generation(root):
    try:
        info = root.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise OSError("Unsafe MaxMind directory")
    try:
        target = os.readlink(root / "current")
    except FileNotFoundError:
        return None
    if not MAXMIND_GENERATION.fullmatch(target):
        raise OSError("Unsafe MaxMind generation")
    return root / target


def sync_maxmind_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def prepare_maxmind_databases(source, length, generation):
    # Spool to disk before extraction. A rejected archive can then receive a
    # structured HTTP error after the incoming request body has been read.
    with tempfile.TemporaryFile(dir=generation) as payload:
        remaining = length
        deadline = time.monotonic() + MAXMIND_UPLOAD_SECONDS
        while remaining:
            if time.monotonic() >= deadline:
                raise TimeoutError("MaxMind upload timed out")
            chunk = source.read1(min(COPY_BYTES, remaining))
            if not chunk:
                raise MaxMindError(400, "invalid_archives")
            payload.write(chunk)
            remaining -= len(chunk)
        payload.seek(0)
        archive_lengths = MAXMIND_LENGTHS.unpack(payload.read(MAXMIND_LENGTHS.size))
        if not all(archive_lengths) or sum(archive_lengths) + MAXMIND_LENGTHS.size != length:
            raise MaxMindError(400, "invalid_archives")
        databases = []
        for (kind, limit), size in zip(MAXMIND_EDITIONS, archive_lengths):
            edition = "GeoLite2-" + kind
            destination = generation / (edition + ".mmdb")
            try:
                extract_maxmind_database(payload, size, edition, limit, destination)
                databases.append(maxmind_database_details(destination, edition, limit))
            except (ValueError, EOFError, gzip.BadGzipFile, tarfile.TarError, zlib.error, RecursionError) as error:
                raise MaxMindError(400, "invalid_" + kind.lower() + "_archive") from error
        return databases


def checked_hub_credentials(socket_path: Path, token_path: Path, uid: int) -> str:
    """Reject symlinks, wrong owners, accessible secrets and non-regular tokens."""
    parent = os.lstat(socket_path.parent)
    endpoint = os.lstat(socket_path)
    if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != uid or
            parent.st_mode & 0o077 or not stat.S_ISSOCK(endpoint.st_mode) or
            endpoint.st_uid != uid or endpoint.st_mode & 0o077):
        raise ValueError("Unsafe private C++ socket")
    fd = os.open(token_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid or
                info.st_nlink != 1 or info.st_mode & 0o077 or
                not 64 <= info.st_size <= 66):
            raise ValueError("Unsafe private C++ token")
        token = os.read(fd, 67).removesuffix(b"\n")
        if not re.fullmatch(rb"[0-9a-fA-F]{64}", token):
            raise ValueError("Invalid private C++ token")
        return token.decode("ascii")
    finally:
        os.close(fd)


class HubConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.host)


def serving_tls(method, socket_path=LIVE_SOCKET, token_path=LIVE_TOKEN):
    token = checked_hub_credentials(socket_path, token_path, os.geteuid())
    upstream = HubConnection(str(socket_path), timeout=2)
    try:
        upstream.request(method, "/api/v1/tls/reload", headers={
            "Host": "localhost", "Authorization": "Bearer " + token, "Connection": "close",
        })
        response = upstream.getresponse()
        body = response.read(4097)
        if response.status != 200 or len(body) > 4096:
            raise ValueError("TLS reload unavailable")
        return json.loads(body)
    finally:
        upstream.close()


def tls_reload(mode):
    managed = "/etc/dc24h-tls/served/current/"
    try:
        if os.geteuid() == 0 or os.geteuid() != pwd.getpwnam("dc24h-stage3").pw_uid:
            raise ValueError("Invalid reload identity")
        hostname = os.environ["DC24H_TLS_RELOAD_HOSTNAME"]
        status = serving_tls("GET")
        if status != {"schema": 1, "hostname": hostname, "certificate_chain": managed + "fullchain.pem",
                      "private_key_path": managed + "privkey.pem"}:
            raise ValueError("Unmanaged TLS listener")
        if mode == "tls-reload" and serving_tls("POST") != {"status": "reloaded"}:
            raise ValueError("TLS reload refused")
        return 0
    except (OSError, ValueError, KeyError, http.client.HTTPException):
        print("dc24h ADCS TLS reload unavailable or refused", file=sys.stderr)
        return 1


class BridgeHandler(BaseHTTPRequestHandler):
    server_version = ""
    sys_version = ""
    protocol_version = "HTTP/1.0"

    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def log_message(self, *_args):
        # Passwords, grants, mailbox and hub-token material never reach logs.
        pass

    def reply(self, code: int, body: bytes = b'{"error":"unavailable"}'):
        self.send_response_only(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.forward()

    def do_POST(self):
        self.forward()

    def authorize_maxmind(self, digest, operation):
        body = urlencode({"operation": "maxminddb." + operation, "session_digest": digest})
        upstream = HubConnection(str(self.server.hub_socket), timeout=4)
        try:
            upstream.request("POST", "/api/v1/stage4/admin", body=body, headers={
                "Authorization": "Bearer " + self.server.hub_token,
                "Content-Type": "application/x-www-form-urlencoded",
                "Connection": "close", "Host": "localhost",
            })
            response = upstream.getresponse()
            if response.status == 401:
                raise MaxMindError(401, "unauthorized")
            if response.status == 403:
                raise MaxMindError(403, "forbidden")
            if response.status != 200 or json.loads(response.read(128)) != {"authorized": True}:
                raise MaxMindError(503, "maxminddb_unavailable")
        finally:
            upstream.close()

    def install_maxmind(self, root, digest, length):
        if not self.server.maxmind_upload.acquire(blocking=False):
            raise MaxMindError(409, "maxminddb_busy")
        try:
            try:
                root.mkdir(mode=0o700)
            except FileExistsError:
                pass
            else:
                sync_maxmind_directory(root.parent)
            current = current_maxmind_generation(root)
            # Recover staging directories left by an interrupted bridge.
            for entry in root.iterdir():
                if entry != current and MAXMIND_GENERATION.fullmatch(entry.name) and not entry.is_symlink():
                    shutil.rmtree(entry)
            generation = root / ("set-" + secrets.token_hex(16))
            generation.mkdir(mode=0o700)
            published = False
            pending = root / ".current"
            try:
                databases = prepare_maxmind_databases(self.rfile, length, generation)
                self.authorize_maxmind(digest, "install")
                sync_maxmind_directory(generation)
                pending.unlink(missing_ok=True)
                pending.symlink_to(generation.name)
                with self.server.maxmind_catalog:
                    os.replace(pending, root / "current")
                    published = True
                    try:
                        sync_maxmind_directory(root)
                    except OSError as error:
                        raise MaxMindError(503, "outcome_unknown") from error
                    if current is not None:
                        shutil.rmtree(current, ignore_errors=True)
                return databases
            finally:
                pending.unlink(missing_ok=True)
                if not published:
                    shutil.rmtree(generation, ignore_errors=True)
        finally:
            self.server.maxmind_upload.release()

    def forward_maxmind(self):
        upload = self.command == "POST"
        length = self.headers.get("Content-Length")
        digests = self.headers.get_all("X-DC24H-Stage4-Session-Digest", [])
        try:
            if (self.headers.get_all("Transfer-Encoding") or len(self.headers.get_all("Content-Length", [])) > 1 or
                    len(digests) != 1 or not re.fullmatch(r"[a-f0-9]{64}", digests[0])):
                raise MaxMindError(400, "bad_request")
            if upload:
                if (self.headers.get_all("Content-Type") != ["application/octet-stream"] or not length or
                        not re.fullmatch(r"[1-9][0-9]{0,8}", length) or int(length) <= MAXMIND_LENGTHS.size):
                    raise MaxMindError(400, "invalid_archives")
                if int(length) > MAXMIND_UPLOAD_BYTES:
                    raise MaxMindError(413, "upload_too_large")
            elif length not in (None, "0"):
                raise MaxMindError(400, "bad_request")
            self.authorize_maxmind(digests[0], "install" if upload else "status")
            root = LIVE_TOKEN.parent / "maxminddb"
            if upload:
                databases = self.install_maxmind(root, digests[0], int(length))
            else:
                with self.server.maxmind_catalog:
                    current = current_maxmind_generation(root)
                    databases = [
                        maxmind_database_details(current / ("GeoLite2-" + kind + ".mmdb"), "GeoLite2-" + kind, limit)
                        for kind, limit in MAXMIND_EDITIONS
                    ] if current is not None else []
            status, result = 200, {"databases": databases}
        except MaxMindError as error:
            status, result = error.status, {"error": error.code}
        except (OSError, ValueError, ImportError, http.client.HTTPException):
            status, result = 503, {"error": "maxminddb_unavailable"}
        try:
            self.reply(status, json.dumps(result).encode("ascii"))
        except OSError:
            pass

    def forward(self):
        if self.path == MAXMIND_ROUTE:
            self.forward_maxmind()
            return
        live_path = (LIVE_ROUTES if self.command == "GET" else LIVE_POST_ROUTES).get(self.path)
        if not live_path and (self.command, self.path) not in ROUTES:
            self.reply(404, b'{"error":"not_found"}')
            return
        if self.headers.get("Transfer-Encoding") or len(self.headers.get_all("Content-Length", [])) > 1:
            self.reply(400)
            return
        length = self.headers.get("Content-Length")
        if self.command == "POST":
            if (not length or not re.fullmatch(r"[1-9][0-9]{0,4}", length) or
                    int(length) > 16384 or
                    self.headers.get("Content-Type") != "application/x-www-form-urlencoded"):
                self.reply(400)
                return
        elif length not in (None, "0"):
            self.reply(400)
            return
        token = self.server.hub_token
        socket_path = self.server.hub_socket
        if live_path:
            try:
                token = checked_hub_credentials(LIVE_SOCKET, LIVE_TOKEN, os.geteuid())
            except (ValueError, OSError):
                self.reply(503)
                return
            socket_path = LIVE_SOCKET
        headers = {"Authorization": "Bearer " + token,
                   "Accept": "application/json", "Connection": "close",
                   "Host": "localhost"}
        for name in GRANT_HEADERS:
            values = self.headers.get_all(name, [])
            if len(values) > 1 or (values and (live_path or not re.fullmatch(r"[a-fA-F0-9]{32,128}", values[0]))):
                self.reply(400)
                return
            if values:
                headers[name] = values[0]
        body = self.rfile.read(int(length)) if self.command == "POST" else None
        if body is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            headers["Content-Length"] = str(len(body))
        timeout = 21 if self.path == "/api/v1/stage4/tls/renewal" else 4
        upstream = HubConnection(str(socket_path), timeout=timeout)
        try:
            upstream.request(self.command, live_path or self.path, body=body, headers=headers)
            response = upstream.getresponse()
            result = response.read(65537)
            if (len(result) > 65536 or not response.getheader("Content-Type", "").lower().startswith("application/json") or
                    response.status not in (200, 400, 401, 403, 404, 405, 409, 429, 503)):
                self.reply(502)
            else:
                self.reply(response.status, result)
        except (OSError, http.client.HTTPException):
            self.reply(502)
        finally:
            upstream.close()


class BridgeServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    block_on_close = True
    request_queue_size = 8

    def __init__(self, path: Path, expected_uid: int, hub_socket: Path, hub_token: str):
        self.expected_uid = expected_uid
        self.hub_socket = hub_socket
        self.hub_token = hub_token
        self.slots = threading.BoundedSemaphore(8)
        self.maxmind_upload = threading.Lock()
        self.maxmind_catalog = threading.Lock()
        super().__init__(str(path), BridgeHandler)
        os.chmod(path, 0o660)

    def verify_request(self, request, _client_address):
        try:
            credentials = request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            _pid, uid, _gid = struct.unpack("3i", credentials)
            return self.expected_uid != 0 and uid == self.expected_uid and self.slots.acquire(blocking=False)
        except OSError:
            return False

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


def main():
    hub_uid = pwd.getpwnam("dc24h-stage3").pw_uid
    webadmin = pwd.getpwnam("dc24h-webadmin")
    if hub_uid == 0 or webadmin.pw_uid == 0 or hub_uid == webadmin.pw_uid or \
            os.geteuid() != hub_uid or os.getegid() != webadmin.pw_gid:
        raise SystemExit("Stage IV bridge: service identity refused")
    parent = os.lstat(BRIDGE_SOCKET.parent)
    if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != hub_uid or
            parent.st_gid != webadmin.pw_gid or (parent.st_mode & 0o777) != 0o750):
        raise SystemExit("Stage IV bridge: unsafe runtime directory")
    for attempt in range(40):
        try:
            token = checked_hub_credentials(AUTH_SOCKET, AUTH_TOKEN, hub_uid)
            break
        except FileNotFoundError:
            if attempt == 39:
                raise SystemExit("Stage IV bridge: C++ auth socket is not ready") from None
            time.sleep(0.25)
    if os.path.lexists(BRIDGE_SOCKET):
        raise SystemExit("Stage IV bridge: socket already exists")
    server = BridgeServer(BRIDGE_SOCKET, webadmin.pw_uid, AUTH_SOCKET, token)
    try:
        server.serve_forever(poll_interval=0.2)
    finally:
        server.server_close()
        BRIDGE_SOCKET.unlink(missing_ok=True)


if __name__ == "__main__":
    if len(sys.argv) == 1:
        main()
    elif sys.argv[1:] in (["tls-probe"], ["tls-reload"]):
        raise SystemExit(tls_reload(sys.argv[1]))
    else:
        raise SystemExit(2)
