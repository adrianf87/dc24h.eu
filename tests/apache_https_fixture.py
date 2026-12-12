"""Run the shipped HTTPS template in a private Apache instance."""

from contextlib import contextmanager, ExitStack
import errno
import grp
import http.client
import os
from pathlib import Path
import pwd
import signal
import socket
import subprocess
import tempfile
import time


HOSTNAME = "dc24h.eu"
LOOPBACK = "127.0.0.1"
MODULES = ("mpm_event", "authz_core", "authz_host", "headers", "dir", "mime", "alias", "autoindex",
           "socache_shmcb", "ssl")


def make_preview_certificate(folder, openssl="openssl"):
    cert, key = folder / "preview.pem", folder / "preview.key"
    subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", f"/CN={HOSTNAME}", "-addext", f"subjectAltName=DNS:{HOSTNAME},IP:{LOOPBACK}",
                    "-addext", "extendedKeyUsage=serverAuth", "-keyout", str(key), "-out", str(cert)],
                   check=True, capture_output=True, timeout=15)
    return cert, key


@contextmanager
def reserve_ports(ipv6):
    with ExitStack() as reservations:
        http = reservations.enter_context(socket.socket())
        https = reservations.enter_context(socket.socket())
        http.bind((LOOPBACK, 0))
        https.bind((LOOPBACK, 0))
        https_port = https.getsockname()[1]
        if ipv6:
            https6 = reservations.enter_context(socket.socket(socket.AF_INET6, socket.SOCK_STREAM))
            https6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            https6.bind(("::1", https_port))
        yield http.getsockname()[1], https_port


def apache_config(work, module_dir, example, assets, cert, key, http_port, https_port, ipv6, inherited):
    user = pwd.getpwnam("nobody") if os.geteuid() == 0 else pwd.getpwuid(os.geteuid())
    group = grp.getgrgid(user.pw_gid).gr_name
    mime = work / "mime.types"
    mime.write_text("text/html html\napplication/javascript js\ntext/css css\nimage/svg+xml svg\n")
    loads = [f'LoadModule {module}_module "{module_dir}/mod_{module}.so"' for module in MODULES]
    lines = [f'ServerRoot "{work}"', *loads, "ServerName localhost", f'PidFile "{work}/apache.pid"',
             f'ErrorLog "{work}/error.log"', f'DefaultRuntimeDir "{work}"', f"User {user.pw_name}",
             f"Group {group}", "StartServers 1", "ServerLimit 1", "ThreadsPerChild 8", "MaxRequestWorkers 8",
             "Timeout 5", f'SSLSessionCache "shmcb:{work}/ssl-cache(512000)"', f'TypesConfig "{mime}"',
             f"Listen {LOOPBACK}:{http_port}", f"Listen {LOOPBACK}:{https_port} https"]
    if ipv6:
        lines.append(f"Listen [::1]:{https_port} https")
    vhosts = (example.read_text(encoding="utf-8")
              .replace("<VirtualHost *:80>", f"<VirtualHost *:{http_port}>")
              .replace("<VirtualHost *:443>", f"<VirtualHost *:{https_port}>")
              .replace(f"https://{HOSTNAME}/", f"https://{HOSTNAME}:{https_port}/")
              .replace("/usr/local/share/dc24h/webadmin", str(assets))
              .replace("/etc/dc24h/webadmin-tls/fullchain.pem", str(cert))
              .replace("/etc/dc24h/webadmin-tls/privkey.pem", str(key)))
    return "\n".join(lines) + "\n" + inherited + "\n" + vhosts


def wait_for_apache(server, http_port, https_port):
    deadline = time.monotonic() + 8
    location = f"https://{HOSTNAME}:{https_port}/"
    while server.poll() is None and time.monotonic() < deadline:
        client = http.client.HTTPConnection(LOOPBACK, http_port, timeout=0.3)
        try:
            client.request("GET", "/", headers={"Host": HOSTNAME})
            with client.getresponse() as result:
                if result.status == 301 and result.getheader("Location") == location:
                    return server.poll() is None
        except (OSError, http.client.HTTPException):
            pass
        finally:
            client.close()
        time.sleep(0.05)
    return False


def stop_apache(server):
    if server.poll() is None:
        server.terminate()
    try:
        server.wait(timeout=5)
    except subprocess.TimeoutExpired:
        os.killpg(server.pid, signal.SIGKILL)
        server.wait(timeout=3)


@contextmanager
def apache_https(apache, module_dir, example, folder, assets, cert, key, *, ipv6=False, inherited=""):
    # Apache opens its own sockets. Keep the reservation through the config
    # check, then retry with fresh ports only if another listener won the bind.
    for _ in range(4):
        with tempfile.TemporaryDirectory(prefix="apache-", dir=folder) as temp:
            work = Path(temp)
            config = work / "httpd.conf"
            command = [apache, "-f", str(config)]
            try:
                with reserve_ports(ipv6) as (http_port, https_port):
                    config.write_text(apache_config(work, module_dir, Path(example), assets, cert, key,
                                                    http_port, https_port, ipv6, inherited), encoding="utf-8")
                    check = subprocess.run([*command, "-t"], capture_output=True, text=True, timeout=10)
                    if check.returncode:
                        raise RuntimeError("Apache syntax check failed: " + check.stderr)
            except OSError as error:
                if error.errno != errno.EADDRINUSE:
                    raise
                continue

            process_log = work / "process.log"
            with process_log.open("wb") as log:
                server = subprocess.Popen([*command, "-DFOREGROUND"], stdout=log, stderr=log,
                                          env={**os.environ, "LC_ALL": "C"}, start_new_session=True)
            try:
                if wait_for_apache(server, http_port, https_port):
                    yield http_port, https_port
                    return
                logs = [file.read_text(errors="replace") for file in (process_log, work / "error.log") if file.exists()]
                diagnostic = "\n".join(logs)[-6000:]
                if server.poll() is None or "Address already in use" not in diagnostic:
                    raise RuntimeError("Isolated Apache failed to start: " + diagnostic)
            finally:
                stop_apache(server)
    raise RuntimeError("Isolated Apache could not bind test ports after four attempts")
