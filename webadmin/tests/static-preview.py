"""Install a verified WebAdmin build and test it using a disposable Apache2 instance."""

from contextlib import contextmanager
import grp
import hashlib
import http.client
import json
import os
from pathlib import Path
import pwd
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))
from apache_https_fixture import apache_https, make_preview_certificate

APACHE = os.environ.get("APACHE2_EXECUTABLE", "apache2")
APACHE_MODULES = Path(os.environ.get("APACHE2_MODULE_DIR", "/usr/lib/apache2/modules"))


def run(*args, **kwargs):
    return subprocess.run(args, cwd=ROOT, check=True, timeout=90, **kwargs)


def install(folder):
    build = folder / "cmake"
    prefix = folder / "custom prefix"
    run("cmake", "-S", str(ROOT), "-B", str(build), "-DBUILD_TESTING=OFF", "-DDC24H_INSTALL_WEBADMIN=ON")
    assets = prefix / "share/dc24h/webadmin"
    assets.mkdir(parents=True)
    (assets / "stale.css").write_text("old asset")
    (assets / "local-note.txt").write_text("existing operator file")
    command = ("cmake", "--install", str(build), "--component", "WebAdmin", "--prefix", str(prefix))
    run(*command)
    assert not (assets / "stale.css").exists()
    backup = list(assets.parent.glob(".webadmin-*/webadmin/local-note.txt"))
    assert len(backup) == 1 and backup[0].read_text() == "existing operator file"
    run(*command)
    assert list(assets.parent.glob(".webadmin-*/webadmin/local-note.txt")) == backup
    return prefix / "etc/dc24h", assets, command


def previous_build(assets):
    """Make two independently requested resources unique to the installed preview."""
    manifest = assets / ".dc24h-build.json"
    release = json.loads(manifest.read_text())
    release.update(version="previous-fixture", commit="0" * 40)
    html = assets / "preview.html"
    markup = html.read_text()
    fixtures = {
        "js": "window.dc24hPreviousBuild = true;",
        "css": ":root { --dc24h-previous-build: present; }",
    }
    for extension, content in fixtures.items():
        digest = hashlib.sha256(content.encode()).hexdigest()
        name = f"assets/previous-{digest[:12]}.{extension}"
        (assets / name).write_text(content)
        release["files"][name] = digest
        markup = markup.replace("</head>", (
            f'<script type="module" src="./{name}"></script></head>' if extension == "js"
            else f'<link rel="stylesheet" href="./{name}"></head>'
        ))
    html.write_text(markup)
    release["files"]["preview.html"] = hashlib.sha256(html.read_bytes()).hexdigest()
    manifest.write_text(json.dumps(release))


def check_rejections(folder):
    # Mutate a separate checkout and build tree so concurrent tests and the
    # artifacts from npm run build are unaffected.
    checkout = folder / "checkout"
    run("git", "clone", "--quiet", "--shared", str(ROOT), str(checkout))
    head = run("git", "rev-parse", "HEAD", capture_output=True, text=True).stdout.strip()
    run("git", "-C", str(checkout), "checkout", "--quiet", "--detach", head)
    dist = checkout / "webadmin/dist"
    shutil.copytree(ROOT / "webadmin/dist", dist)
    manifest = dist / ".dc24h-build.json"
    original = manifest.read_text()
    configure = ("cmake", "-S", str(checkout), "-B", str(folder / "bad"),
                 "-DBUILD_TESTING=OFF", "-DDC24H_INSTALL_WEBADMIN=ON")

    def rejected(command, text):
        result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=30)
        assert result.returncode != 0 and text in result.stderr, result.stdout + result.stderr

    manifest.unlink()
    rejected(configure, "dc24h-build.json")
    for key, wrong in [("version", "0.0.0"), ("commit", "0" * 40)]:
        manifest.write_text(json.dumps({**json.loads(original), key: wrong}))
        rejected(configure, "must match the clean WebAdmin sources")
    manifest.write_text(original)
    asset = next((dist / "assets").glob("*.js"))
    contents = asset.read_bytes()
    asset.unlink()
    rejected(configure, "does not match the files")
    asset.write_bytes(contents)
    run(*configure)
    inst = ("cmake", "--install", str(folder / "bad"), "--component", "WebAdmin",
            "--prefix", str(folder / "rejected-prefix"))
    asset.write_bytes(contents + b"\n")
    rejected(inst, "checksum does not match")
    asset.write_bytes(contents)
    (dist / "extra.txt").write_text("unexpected file")
    rejected(inst, "does not match the files")
    assert not (folder / "rejected-prefix").exists()


@contextmanager
def apache(folder, example, assets):
    config = folder / "httpd.conf"
    user = pwd.getpwnam("nobody") if os.geteuid() == 0 else pwd.getpwuid(os.geteuid())
    group = grp.getgrgid(user.pw_gid).gr_name
    modules = ("mpm_event", "authz_core", "authz_host", "headers", "dir", "mime", "autoindex")
    lines = [
        f'ServerRoot "{folder}"', "ServerName 127.0.0.1", f'PidFile "{folder}/apache.pid"',
        f'ErrorLog "{folder}/apache.log"', f'DefaultRuntimeDir "{folder}"',
        f'User {user.pw_name}', f'Group {group}', 'TypesConfig "/etc/mime.types"',
    ]
    lines.extend(f'LoadModule {name}_module "{APACHE_MODULES}/mod_{name}.so"' for name in modules)
    vhost = example.read_text().replace("/usr/local/share/dc24h/webadmin", f'"{assets}"')
    server = None
    try:
        # Apache expects an explicit Listen port. Retry a competing bind.
        for _ in range(4):
            with socket.socket() as reservation:
                reservation.bind(("127.0.0.1", 0))
                port = reservation.getsockname()[1]
            config.write_text("\n".join(lines) + "\n" + vhost.replace("127.0.0.1:8080", f"127.0.0.1:{port}"))
            # The distro wrapper prepares host runtime directories even for a syntax check.
            run(APACHE, "-t", "-f", str(config))
            log_path = folder / "process.log"
            with log_path.open("wb") as log:
                server = subprocess.Popen(
                    (APACHE, "-f", str(config), "-DFOREGROUND"), stdout=log, stderr=log, start_new_session=True,
                )
            deadline = time.monotonic() + 15
            while server.poll() is None and time.monotonic() < deadline:
                ready = False
                client = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
                try:
                    client.request("GET", "/")
                    response = client.getresponse()
                    ready = response.status == 200 and b'data-webadmin-mode="static-preview"' in response.read()
                except (OSError, http.client.HTTPException):
                    pass
                finally:
                    client.close()
                if ready:
                    yield f"http://127.0.0.1:{port}"
                    return
                time.sleep(0.1)
            log = log_path.read_text(errors="replace")
            apache_log = folder / "apache.log"
            if apache_log.exists():
                log += apache_log.read_text(errors="replace")
            if server.poll() is None or "Address already in use" not in log:
                raise RuntimeError("Apache2 static preview failed to start: " + log[-2000:])
        raise RuntimeError("Could not bind an Apache2 test port")
    finally:
        if server and server.poll() is None:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(server.pid, signal.SIGKILL)
                server.wait(timeout=5)


def main():
    with tempfile.TemporaryDirectory(prefix="dc24h-apache-preview-") as temp:
        folder = Path(temp)
        folder.chmod(0o755)
        configs, assets, update = install(folder)
        check_rejections(folder)
        previous_build(assets)
        cert, key = make_preview_certificate(folder)
        with apache(folder, configs / "apache2-webadmin.conf.example", assets) as http_url, apache_https(
            APACHE, APACHE_MODULES, configs / "apache2-webadmin-https.conf.example", folder, assets, cert, key,
        ) as (_, https_port):
            subprocess.run(("node", "tests/static-preview.mjs", http_url, f"https://127.0.0.1:{https_port}",
                            str(cert), *update),
                           cwd=ROOT / "webadmin", env={**os.environ, "NODE_EXTRA_CA_CERTS": str(cert)},
                           check=True, timeout=75)


if __name__ == "__main__":
    main()
