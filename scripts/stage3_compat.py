"""Test-only Python adapters for TLS fixtures consumed outside scripts/stage3.

The qualification runner, evidence handling, public checks and local hub
exercises live in C++. These small adapters keep existing Python integration
tests' generated-certificate API stable; they are not Stage III job scripts.
"""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import ssl
import subprocess


class Blocked(RuntimeError):
    """An observation could not be made."""


class Mismatch(AssertionError):
    """A controlled synthetic assertion mismatch."""


def _openssl(*arguments):
    return subprocess.run(["openssl", *map(str, arguments)], capture_output=True,
                          check=True, timeout=30).stdout


def authority(root):
    root = Path(root)
    root.mkdir()
    config = root / "openssl.cnf"
    config.write_text(f"""[ca]
default_ca = stage3
[stage3]
database = {root / 'index'}
serial = {root / 'serial'}
new_certs_dir = {root}
certificate = {root / 'ca.pem'}
private_key = {root / 'ca.key'}
default_md = sha256
policy = stage3_dn
[stage3_dn]
commonName = supplied
""")
    (root / "index").touch()
    (root / "index.attr").write_text("unique_subject = no\n")
    (root / "serial").write_text("1000\n")
    _openssl("req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "7",
             "-subj", f"/CN=Stage III synthetic {root.name} CA",
             "-addext", "basicConstraints=critical,CA:TRUE",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign",
             "-out", root / "ca.pem", "-keyout", root / "ca.key")
    return config


def issue(root, issuer, label, *, san="localhost", start=-1, end=1):
    root = Path(root)
    certificate, key = root / (label + ".pem"), root / (label + ".key")
    request, extensions = root / (label + ".csr"), root / (label + ".ext")
    extensions.write_text("basicConstraints=critical,CA:FALSE\n"
                          "keyUsage=critical,digitalSignature,keyEncipherment\n"
                          "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:" + san + "\n")
    _openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost",
             "-out", request, "-keyout", key)
    issued = datetime.now(timezone.utc)
    dates = [(issued + timedelta(days=days)).strftime("%Y%m%d%H%M%SZ") for days in (start, end)]
    _openssl("ca", "-config", issuer, "-batch", "-notext", "-in", request,
             "-out", certificate, "-extfile", extensions, "-startdate", dates[0], "-enddate", dates[1])
    return certificate, key


def loopback_context(ca):
    context = ssl.create_default_context(cafile=str(ca))
    context.hostname_checks_common_name = False
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def write_config(path, pair, *, idle=25, port=0, policy=""):
    cert, key = pair
    Path(path).write_text(f"""[network]
listen=none
adcs_listen=127.0.0.1:{port}
idle_timeout={idle}
max_connections=8

[tls]
certificate={cert}
private_key={key}

[database]
enabled=off

[authentication]
enabled=off

[api]
enabled=off

{policy}
""")
