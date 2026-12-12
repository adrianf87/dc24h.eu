"""Integration checks for the shipped static Apache HTTPS site."""
import argparse
from contextlib import contextmanager, ExitStack
import http.client
import ipaddress
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import warnings

from apache_https_fixture import apache_https, HOSTNAME, LOOPBACK, reserve_ports


TLS12_CIPHERS = {
    "RSA": ("ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-RSA-AES256-GCM-SHA384", "ECDHE-RSA-CHACHA20-POLY1305"),
    "ECDSA": ("ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-ECDSA-CHACHA20-POLY1305"),
}
TLS12_REFUSED = {
    "RSA": ("ECDHE-RSA-AES128-SHA256", "AES128-GCM-SHA256", "DHE-RSA-AES128-GCM-SHA256"),
    "ECDSA": ("ECDHE-ECDSA-AES128-SHA256", "ECDHE-ECDSA-AES128-CCM"),
}
TLS13_CIPHERS = ("TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_128_GCM_SHA256")
TLS13_REFUSED = ("TLS_AES_128_CCM_SHA256", "TLS_AES_128_CCM_8_SHA256")
PRIVATE_FIXTURE = "PRIVATE_FIXTURE_NOT_FOR_HTTP"


def has_ipv6_loopback():
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as listener:
            listener.bind(("::1", 0))
            return True
    except OSError:
        return False


def non_loopback_source():
    try:
        # A UDP connect only selects a local interface. The HTTPS request still
        # goes to a listener bound exclusively to loopback.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as route:
            route.connect(("192.0.2.1", 9))
            source = route.getsockname()[0]
            if not ipaddress.ip_address(source).is_loopback:
                return source
    except OSError:
        pass
    return None


class ApacheHttpsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        stack = ExitStack()
        cls.addClassCleanup(stack.close)
        cls.folder = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="dc24h-apache-https-")))
        cls.folder.chmod(0o755)
        cls.assets = cls.folder / "webadmin"
        cls.assets.mkdir()
        (cls.assets / "assets").mkdir()
        cls.preview = b"<!doctype html><title>dc24h.eu</title><h1>HTTPS preview fixture</h1>\n"
        (cls.assets / "preview.html").write_bytes(cls.preview)
        (cls.assets / "assets" / "panel.js").write_text('export const project = "dc24h.eu";\n')
        (cls.assets / "assets" / "panel.css").write_text("body { color: black; }\n")
        for name in ("index.html", "remote.html", ".env", "secret", "assets/private.PEM.js",
                     "assets/admin.token.js", "assets/denied.js"):
            (cls.assets / name).write_text(PRIVATE_FIXTURE)
        external = cls.folder / "external"
        external.mkdir()
        (external / "sample.js").write_text(PRIVATE_FIXTURE)
        (cls.assets / "assets" / "symlink.js").symlink_to(external / "sample.js")
        cls.inherited = f"""
            DirectoryIndex index.html
            <Directory "{cls.folder}">
                Options SymLinksIfOwnerMatch
            </Directory>
            Alias "/icons/" "{external}/"
            Alias "/assets/alias.js" "{external}/sample.js"
            <Directory "{external}">
                Require all granted
            </Directory>
            <Files "denied.js">
                Require all denied
            </Files>
        """
        cls.ca, ca_key = cls.folder / "ca.pem", cls.folder / "ca.key"
        cls.openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                    "-subj", "/CN=WebAdmin test CA", "-addext", "basicConstraints=critical,CA:TRUE,pathlen:1",
                    "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", ca_key, "-out", cls.ca)
        cls.issuer = cls.issue("issuer", (cls.ca, ca_key), "WebAdmin test issuer",
                               "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n")
        cls.rsa_leaf, cls.rsa_key = cls.issue_server("rsa")
        cls.rsa_chain = cls.fullchain(cls.rsa_leaf)
        cls.ipv6 = has_ipv6_loopback()
        cls.http_port, cls.https_port = stack.enter_context(cls.serve(cls.rsa_chain, cls.rsa_key, ipv6=cls.ipv6))

    @classmethod
    def openssl(cls, *arguments, check=True, **options):
        return subprocess.run([cls.options.openssl, *arguments], check=check, capture_output=True,
                              text=True, timeout=15, **options)

    @classmethod
    def issue(cls, name, issuer, subject, extensions, *, ecdsa=False, expired=False):
        folder = cls.folder / name
        folder.mkdir()
        csr, cert, key = folder / "request.pem", folder / "certificate.pem", folder / "private.key"
        parameters = ("ec", "-pkeyopt", "ec_paramgen_curve:prime256v1") if ecdsa else ("rsa:2048",)
        cls.openssl("req", "-new", "-newkey", *parameters, "-nodes", "-subj", f"/CN={subject}",
                    "-keyout", key, "-out", csr)
        extfile = folder / "extensions.cnf"
        extfile.write_text(extensions)
        if expired:
            # openssl ca supports fixed validity dates on OpenSSL 1.1.1 and 3.x.
            (folder / "index").touch()
            (folder / "serial").write_text("01\n")
            config = folder / "ca.cnf"
            config.write_text(f"""[ca]
default_ca = signer
[signer]
database = {folder / "index"}
serial = {folder / "serial"}
new_certs_dir = {folder}
default_md = sha256
policy = names
[names]
commonName = supplied
""")
            cls.openssl("ca", "-batch", "-config", config, "-cert", issuer[0], "-keyfile", issuer[1],
                        "-startdate", "20000101000000Z", "-enddate", "20000102000000Z",
                        "-extfile", extfile, "-in", csr, "-out", cert, "-notext")
        else:
            cls.openssl("x509", "-req", "-in", csr, "-CA", issuer[0], "-CAkey", issuer[1], "-CAcreateserial",
                        "-days", "1", "-extfile", extfile, "-out", cert)
        return cert, key

    @classmethod
    def issue_server(cls, name, *, ecdsa=False, expired=False):
        usage = "digitalSignature" if ecdsa else "digitalSignature,keyEncipherment"
        return cls.issue(name, cls.issuer, HOSTNAME, f"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,{usage}\n"
                         f"extendedKeyUsage=serverAuth\nsubjectAltName=DNS:{HOSTNAME},IP:{LOOPBACK},IP:::1\n",
                         ecdsa=ecdsa, expired=expired)

    @classmethod
    def fullchain(cls, leaf):
        fullchain = leaf.with_name("fullchain.pem")
        fullchain.write_bytes(leaf.read_bytes() + cls.issuer[0].read_bytes())
        return fullchain

    @classmethod
    def serve(cls, cert, key, *, ipv6=False):
        return apache_https(cls.options.apache, cls.options.modules, cls.options.example, cls.folder, cls.assets,
                            cert, key, ipv6=ipv6, inherited=cls.inherited)

    def tls(self, port, context=None, *, hostname=HOSTNAME, address=LOOPBACK, source=None):
        if context is None:
            context = ssl.create_default_context(cafile=str(self.ca))
        with socket.create_connection((address, port), timeout=3, source_address=source) as raw:
            return context.wrap_socket(raw, server_hostname=hostname)

    def get(self, path="/", *, address=LOOPBACK, source=None):
        with self.tls(self.https_port, address=address, source=source) as peer:
            peer.sendall(f"GET {path} HTTP/1.1\r\nHost: {HOSTNAME}\r\nConnection: close\r\n\r\n".encode())
            with http.client.HTTPResponse(peer) as response:
                response.begin()
                return response.status, dict(response.getheaders()), response.read()

    def test_http_redirect_preserves_path_query_and_ignores_untrusted_host(self):
        for host in (HOSTNAME, "untrusted.example"):
            with self.subTest(host=host):
                client = http.client.HTTPConnection(LOOPBACK, self.http_port, timeout=3)
                self.addCleanup(client.close)
                client.request("GET", "/assets/panel.js?sample=1", headers={"Host": host})
                with client.getresponse() as result:
                    self.assertEqual(result.status, 301)
                    self.assertEqual(result.getheader("Location"),
                                     f"https://{HOSTNAME}:{self.https_port}/assets/panel.js?sample=1")
                    self.assertIsNone(result.getheader("Strict-Transport-Security"))

    def test_verified_tls_serves_only_preview_and_build_assets(self):
        for path, mime, content in (("/", "text/html", self.preview), ("/preview.html", "text/html", self.preview),
                                    ("/assets/panel.js", "application/javascript", b"dc24h.eu"),
                                    ("/assets/panel.css", "text/css", b"color: black")):
            with self.subTest(path=path):
                status, headers, body = self.get(path)
                self.assertEqual(status, 200)
                self.assertTrue(headers["Content-Type"].startswith(mime))
                self.assertIn(content, body)
                if mime == "text/html":
                    self.assertEqual(headers["Cache-Control"], "no-cache")

    def test_headers_apply_to_success_and_denied_or_missing_resources(self):
        for path, expected in (("/", 200), ("/admin-api/v1/status", 403), ("/assets/missing.js", 404)):
            with self.subTest(path=path):
                status, headers, _ = self.get(path)
                self.assertEqual(status, expected)
                self.assertEqual(headers["Strict-Transport-Security"], "max-age=300")
                self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
                self.assertIn("form-action 'none'", headers["Content-Security-Policy"])
                self.assertIn("camera=()", headers["Permissions-Policy"])
                self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
                self.assertEqual(headers["Referrer-Policy"], "no-referrer")
                self.assertEqual(headers["X-Frame-Options"], "DENY")

    def test_private_paths_and_inherited_access_are_denied(self):
        for path in ("/admin-api", "/admin-api/v1/status", "/api/v1/health", "/.env", "/secret",
                     "/assets/private.PEM.js", "/assets/admin.token.js", "/assets/denied.js", "/index.html",
                     "/remote.html", "/assets/", "/assets/symlink.js", "/assets/alias.js", "/icons/sample.js"):
            with self.subTest(path=path):
                status, _, body = self.get(path)
                self.assertEqual(status, 403)
                self.assertNotIn(PRIVATE_FIXTURE.encode(), body)

    def require_network(self, available, description):
        if not available:
            if self.options.require_network:
                self.fail(description)
            self.skipTest(description)

    def test_non_loopback_source_is_denied(self):
        source = non_loopback_source()
        self.require_network(source, "No non-loopback IPv4 source address is available")
        for path in ("/", "/assets/panel.js", "/assets/alias.js", "/icons/sample.js"):
            with self.subTest(path=path):
                status, _, _ = self.get(path, source=(source, 0))
                self.assertEqual(status, 403)

    def test_ipv6_loopback_can_access_preview(self):
        self.require_network(self.ipv6, "IPv6 loopback is unavailable")
        status, _, body = self.get(address="::1")
        self.assertEqual(status, 200)
        self.assertEqual(body, self.preview)

    def check_tls12(self, port, key_type):
        context = ssl.create_default_context(cafile=str(self.ca))
        context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_2
        for cipher in TLS12_CIPHERS[key_type]:
            with self.subTest(cipher=cipher):
                context.set_ciphers(cipher)
                with self.tls(port, context) as peer:
                    self.assertEqual(peer.version(), "TLSv1.2")
                    self.assertEqual(peer.cipher()[0], cipher)
        for cipher in TLS12_REFUSED[key_type]:
            with self.subTest(cipher=cipher):
                context.set_ciphers(cipher)
                with self.assertRaises(ssl.SSLError) as failure:
                    self.tls(port, context).close()
                self.assertIn("ALERT_HANDSHAKE_FAILURE", failure.exception.reason)

    def test_tls12_cipher_policy_with_rsa(self):
        self.check_tls12(self.https_port, "RSA")

    def test_tls12_and_tls13_cipher_policy_with_ecdsa(self):
        leaf, key = self.issue_server("ecdsa", ecdsa=True)
        with self.serve(self.fullchain(leaf), key) as (_, port):
            self.check_tls12(port, "ECDSA")
            self.check_tls13(port)

    def check_tls13(self, port):
        # Python's SSLContext cannot select TLS 1.3 suites. OpenSSL offers the
        # server exactly one suite per handshake and verifies the chain.
        for cipher in (*TLS13_CIPHERS, *TLS13_REFUSED):
            with self.subTest(cipher=cipher):
                result = self.openssl("s_client", "-connect", f"{LOOPBACK}:{port}", "-servername", HOSTNAME,
                                      "-verify_hostname", HOSTNAME, "-verify_return_error", "-CAfile", self.ca,
                                      "-tls1_3", "-ciphersuites", cipher, "-cipher", "DEFAULT:@SECLEVEL=0",
                                      "-brief", input="", check=False)
                if cipher in TLS13_CIPHERS:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("Protocol version: TLSv1.3", result.stderr)
                    self.assertIn(f"Ciphersuite: {cipher}", result.stderr)
                    self.assertIn("Verification: OK", result.stderr)
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("alert handshake failure", result.stderr.lower())

    def test_tls13_cipher_policy_with_rsa(self):
        self.check_tls13(self.https_port)

    def test_legacy_tls_versions_are_rejected(self):
        for version in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1):
            with self.subTest(version=version), warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                context = ssl.create_default_context(cafile=str(self.ca))
                context.minimum_version = context.maximum_version = version
                context.set_ciphers("ALL:@SECLEVEL=0")
                with self.assertRaises(ssl.SSLError) as failure:
                    self.tls(self.https_port, context).close()
                self.assertIn("ALERT_PROTOCOL_VERSION", failure.exception.reason)

    def test_untrusted_certificate_and_wrong_hostname_are_rejected(self):
        with self.assertRaises(ssl.SSLCertVerificationError) as untrusted:
            self.tls(self.https_port, ssl.create_default_context()).close()
        self.assertEqual(untrusted.exception.verify_code, 20)
        with self.assertRaises(ssl.SSLCertVerificationError) as wrong_name:
            self.tls(self.https_port, hostname="wrong.invalid").close()
        self.assertEqual(wrong_name.exception.verify_code, 62)

    def test_expired_leaf_and_incomplete_chain_are_rejected(self):
        expired, key = self.issue_server("expired", expired=True)
        for cert, cert_key, code in ((self.fullchain(expired), key, 10), (self.rsa_leaf, self.rsa_key, 20)):
            with self.subTest(verify_code=code), self.serve(cert, cert_key) as (_, port):
                with self.assertRaises(ssl.SSLCertVerificationError) as failure:
                    self.tls(port).close()
                self.assertEqual(failure.exception.verify_code, code)

    def test_missing_credentials_and_mismatched_key_are_rejected(self):
        missing = self.folder / "absent.pem"
        for cert, key in ((missing, self.rsa_key), (self.rsa_chain, missing)):
            with self.subTest(cert=cert, key=key), self.assertRaisesRegex(RuntimeError, "syntax check failed"):
                with self.serve(cert, key):
                    pass
        wrong_key = self.folder / "wrong.key"
        self.openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", wrong_key)
        with self.assertRaisesRegex(RuntimeError, r"(?i)do not match|mismatch"):
            with self.serve(self.rsa_chain, wrong_key):
                pass

    def test_startup_retries_after_a_competing_bind(self):
        with socket.socket() as competing:
            competing.bind((LOOPBACK, 0))
            competing.listen()
            occupied = competing.getsockname()[1]
            attempts = []

            @contextmanager
            def reserve_with_conflict(ipv6):
                with reserve_ports(ipv6) as (http_port, https_port):
                    attempts.append(http_port)
                    yield (occupied if len(attempts) == 1 else http_port), https_port

            with patch("apache_https_fixture.reserve_ports", reserve_with_conflict):
                with self.serve(self.rsa_chain, self.rsa_key) as (http_port, _):
                    self.assertNotEqual(http_port, occupied)
            self.assertGreaterEqual(len(attempts), 2)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apache")
    parser.add_argument("modules")
    parser.add_argument("example")
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--require-network", action="store_true")
    ApacheHttpsTests.options, unittest_args = parser.parse_known_args()
    unittest.main(argv=[sys.argv[0], *unittest_args])
