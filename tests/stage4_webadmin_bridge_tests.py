"""Real AF_UNIX regression, no sudo/network/VPS required."""

import http.client
from http.server import BaseHTTPRequestHandler
import io
import json
import os
from pathlib import Path
import socket
import socketserver
import tarfile
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs

from scripts import stage4_webadmin_bridge as bridge
from scripts.stage4_webadmin_bridge import (BridgeServer, HubConnection,
                                            checked_hub_credentials)


class Upstream(BaseHTTPRequestHandler):
    seen = []

    def log_message(self, *_args):
        pass

    def do_POST(self):
        self.respond()

    def do_GET(self):
        self.respond()

    def respond(self):
        # Consume the forwarded POST body before closing the upstream socket.
        # Otherwise Linux may RST a response that the bridge is still reading.
        body = b""
        if self.command == "POST":
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
        Upstream.seen.append((self.command, self.path, dict(self.headers)))
        status = 200
        content = b'{"schema":2,"safe":true}'
        if self.path == "/api/v1/stage4/admin" and body.startswith(b"operation=maxminddb."):
            fields = parse_qs(body.decode("ascii"))
            operation = fields["operation"][0]
            digest = fields["session_digest"][0]
            if digest == "c" * 64:
                status, content = 401, b'{"error":"unauthorized"}'
            elif operation == "maxminddb.install" and digest != "a" * 64:
                status, content = 403, b'{"error":"forbidden"}'
            else:
                content = b'{"authorized":true}'
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)


class LocalServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


class BridgeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="dc24h-stage4-bridge-")
        self.root = Path(self.temp.name)
        self.private = self.root / "hub"
        self.private.mkdir(mode=0o700)
        self.socket = self.private / "api.sock"
        self.token_file = self.private / "api.token"
        self.token_file.write_text("d" * 64 + "\n", encoding="ascii")
        self.token_file.chmod(0o600)
        try:
            self.hub = LocalServer(str(self.socket), Upstream)
        except PermissionError as error:
            # Some local executors prohibit AF_UNIX entirely. Hosted Ubuntu
            # CI MUST execute the real peer/socket regressions without skip.
            self.temp.cleanup()
            if error.errno == 1 and os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
                self.skipTest("Local sandbox prohibits AF_UNIX; hosted Ubuntu CI must test it")
            raise
        self.socket.chmod(0o600)
        self.hub_worker = threading.Thread(target=self.hub.serve_forever, daemon=True)
        self.hub_worker.start()
        self.bridge_socket = self.root / "bridge.sock"
        self.bridge = BridgeServer(self.bridge_socket, os.geteuid(), self.socket,
                                   checked_hub_credentials(self.socket, self.token_file, os.geteuid()))
        self.worker = threading.Thread(target=self.bridge.serve_forever, daemon=True)
        self.worker.start()
        Upstream.seen = []

    def tearDown(self):
        self.bridge.shutdown()
        self.bridge.server_close()
        self.hub.shutdown()
        self.hub.server_close()
        self.temp.cleanup()

    def call(self, method, path, headers=None, body=None):
        conn = HubConnection(str(self.bridge_socket), timeout=2)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            res = conn.getresponse()
            return res.status, res.read()
        finally:
            conn.close()

    def assert_post_route_denied(self, path, headers, body):
        # An unknown route is rejected before its POST body is consumed.
        # Linux may reset the AF_UNIX connection while the client sends it;
        # a 404 response and an early close both deny access to the upstream.
        try:
            status, _ = self.call("POST", path, headers, body)
        except (BrokenPipeError, ConnectionResetError,
                http.client.RemoteDisconnected):
            return
        self.assertEqual(status, 404)

    def test_tls_bridge_only_forwards_the_account_service_contract(self):
        form = {"Content-Type": "application/x-www-form-urlencoded"}
        self.assertEqual(self.call("POST", "/api/v1/stage4/tls/renewal", form, b"operation=status")[0], 200)
        self.assert_post_route_denied("/api/v1/tls/reload", form, b"operation=status")
        self.assert_post_route_denied("/api/v1/stage4/tls/renewal/check", form, b"operation=status")
        self.assertEqual(self.call("GET", "/api/v1/stage4/tls/renewal")[0], 404)
        self.assertEqual([(method, path) for method, path, _ in Upstream.seen],
                         [("POST", "/api/v1/stage4/tls/renewal")])

    def test_allowlist_real_peer_and_hidden_hub_bearer(self):
        self.assertEqual(self.bridge_socket.stat().st_mode & 0o777, 0o660)
        status, result = self.call("POST", "/api/v1/admin/access",
                                   {"Content-Type": "application/x-www-form-urlencoded",
                                    "Authorization": "Bearer attacker"}, b"proof=synthetic")
        self.assertEqual(status, 200)
        self.assertIn(b'"safe":true', result)
        self.assertEqual(Upstream.seen[-1][0:2], ("POST", "/api/v1/admin/access"))
        self.assertEqual(Upstream.seen[-1][2]["Authorization"], "Bearer " + "d" * 64)
        self.assertEqual(self.call("GET", "/api/v1/management")[0], 200)
        self.assertEqual(self.call("GET", "/api/v1/status")[0], 200)
        self.assertEqual(self.call("GET", "/api/v1/stage4/identity-summary")[0], 200)
        self.assertEqual(self.call("GET", "/api/v1/accounts")[0], 404)
        self.assertEqual(self.call("GET", "/api/v1/users")[0], 404)
        self.assertEqual(self.call("POST", "/api/v1/stage4/identity-summary")[0], 404)
        self.assertEqual(self.call("POST", "/api/v1/management")[0], 404)
        self.assertEqual(self.call("GET", "/api/v1/admin/access")[0], 404)
        self.assertEqual(len(Upstream.seen), 4)

    def test_smuggling_and_oversized_password_request_denied(self):
        # The bridge rejects malformed framing before reading the request body.
        # Depending on scheduling, an invalid writer sees HTTP 400 or an early
        # close. Only these deliberately malformed requests allow early close.
        for headers in (
            {"Content-Type": "application/x-www-form-urlencoded",
             "Transfer-Encoding": "chunked"},
            {"Content-Type": "application/x-www-form-urlencoded",
             "Content-Length": "16385"},
        ):
            with self.subTest(headers=headers):
                try:
                    status, _ = self.call("POST", "/api/v1/admin/access",
                                          headers, b"x=1")
                except (BrokenPipeError, ConnectionResetError,
                        http.client.RemoteDisconnected):
                    pass
                else:
                    self.assertEqual(status, 400)
        self.assertEqual(self.call("GET", "/api/v1/status", {"Content-Length": "2"})[0], 400)
        self.assertEqual(Upstream.seen, [])

    def test_maxmind_installs_all_three_or_preserves_the_previous_set(self):
        editions = ["GeoLite2-ASN", "GeoLite2-City", "GeoLite2-Country"]
        owner = {"X-DC24H-Stage4-Session-Digest": "a" * 64}
        staff = {"X-DC24H-Stage4-Session-Digest": "b" * 64}
        upload = {"Content-Type": "application/octet-stream"}

        def pack(epoch, *, wrong_city=False):
            archives = []
            for edition in editions:
                inner = "GeoLite2-Country" if wrong_city and edition == "GeoLite2-City" else edition
                contents = str(epoch).encode("ascii")
                stream = io.BytesIO()
                with tarfile.open(fileobj=stream, mode="w:gz") as archive:
                    member = tarfile.TarInfo(f"{edition}_20261204/{inner}.mmdb")
                    member.size = len(contents)
                    archive.addfile(member, io.BytesIO(contents))
                archives.append(stream.getvalue())
            return bridge.MAXMIND_LENGTHS.pack(*map(len, archives)) + b"".join(archives)

        def details(path, edition, _limit):
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            contents = path.read_text(encoding="ascii")
            return {"edition": edition, "build_epoch": int(contents), "size": len(contents)}

        def status(headers):
            code, reply = self.call("GET", bridge.MAXMIND_ROUTE, headers)
            return code, json.loads(reply)

        def install(epoch, *, wrong_city=False, who=owner):
            code, reply = self.call("POST", bridge.MAXMIND_ROUTE, {**who, **upload},
                                    pack(epoch, wrong_city=wrong_city))
            return code, json.loads(reply)

        with patch.object(bridge, "LIVE_TOKEN", self.token_file), patch.object(bridge, "maxmind_database_details", details):
            self.assertEqual(status(staff), (200, {"databases": []}))
            self.assertEqual(status({"X-DC24H-Stage4-Session-Digest": "c" * 64})[0], 401)
            self.assertEqual(install(1796342400, who=staff)[0], 403)
            code, installed = install(1796342400)
            self.assertEqual(code, 200)
            self.assertEqual([db["edition"] for db in installed["databases"]], editions)
            self.assertEqual([db["build_epoch"] for db in installed["databases"]], [1796342400] * 3)
            root = self.private / "maxminddb"
            previous = (root / "current").readlink()
            self.assertEqual(install(1796428800, wrong_city=True), (400, {"error": "invalid_city_archive"}))
            self.assertEqual((root / "current").readlink(), previous)
            self.assertEqual(status(staff), (200, installed))
            code, updated = install(1796428800)
            self.assertEqual(code, 200)
            self.assertEqual([db["build_epoch"] for db in updated["databases"]], [1796428800] * 3)
            self.assertFalse((root / previous).exists())
            self.assertEqual(status(staff), (200, updated))

    def test_live_hub_routes_use_separate_socket(self):
        live = self.root / "live"
        live.mkdir(mode=0o700)
        live_socket = live / "hub.sock"
        live_token = live / "api.token"
        live_token.write_text("e" * 64, encoding="ascii")
        live_token.chmod(0o600)
        with LocalServer(str(live_socket), Upstream) as server:
            live_socket.chmod(0o600)
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                with patch.object(bridge, "LIVE_SOCKET", live_socket), patch.object(bridge, "LIVE_TOKEN", live_token):
                    for probe in ("status", "users", "health", "ready"):
                        self.assertEqual(self.call("GET", "/api/v1/stage4/hub/" + probe)[0], 200)
                        self.assertEqual(Upstream.seen[-1][0:2], ("GET", "/api/v1/" + probe))
                        self.assertEqual(Upstream.seen[-1][2]["Authorization"], "Bearer " + "e" * 64)
                    form = {"Content-Type": "application/x-www-form-urlencoded"}
                    for endpoint, body in (("hublist/entry", b"action=add&slot=12&field=entry&value="),
                                           ("hublist/limit", b"max_entries=12"),
                                           ("hub/share-limits", b"scope=global&min_share=0&max_share=4096"),
                                           ("hub/user-limits", b"scope=guest&max_users=10")):
                        path = "/api/v1/stage4/" + endpoint
                        self.assertEqual(self.call("POST", path, form, body)[0], 200)
                        self.assertEqual(Upstream.seen[-1][0:2], ("POST", path))
                        self.assertEqual(Upstream.seen[-1][2]["Authorization"], "Bearer " + "e" * 64)
                        self.assertEqual(self.call("GET", path)[0], 404)
                    self.assertEqual(self.call("POST", "/api/v1/stage4/hub/status")[0], 404)
                    self.assertEqual(self.call("GET", "/api/v1/stage4/hub/restart")[0], 404)
                    live_token.chmod(0o644)
                    self.assertEqual(self.call("GET", "/api/v1/stage4/hub/status")[0], 503)
                    self.assertEqual(self.call("GET", "/api/v1/status")[0], 200)
                    self.assertEqual(Upstream.seen[-1][2]["Authorization"], "Bearer " + "d" * 64)
            finally:
                server.shutdown()
                worker.join()

    def test_peer_uid_mismatch_is_refused_before_http(self):
        self.bridge.expected_uid = os.geteuid() + 1
        with self.assertRaises((OSError, http.client.HTTPException)):
            self.call("GET", "/api/v1/status")
        self.assertEqual(Upstream.seen, [])

    def test_unsafe_hub_token_is_rejected(self):
        self.token_file.chmod(0o644)
        with self.assertRaises(ValueError):
            checked_hub_credentials(self.socket, self.token_file, os.geteuid())
        self.token_file.chmod(0o600)
        self.token_file.unlink()
        self.token_file.symlink_to(self.socket)
        with self.assertRaises((OSError, ValueError)):
            checked_hub_credentials(self.socket, self.token_file, os.geteuid())


if __name__ == "__main__":
    unittest.main()
