#!/usr/bin/env python3
"""Install and restore disposable vhosts on the GitHub-hosted Ubuntu matrix."""
import filecmp
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile


SITE = Path("/etc/apache2/sites-available/dc24h-stage4-webadmin.conf")
ENABLED = Path("/etc/apache2/sites-enabled/dc24h-stage4-webadmin.conf")
APACHE_MODULES = (
    "mpm_event",
    "authz_core",
    "ssl",
    "rewrite",
    "headers",
    "proxy",
    "proxy_http",
    "dir",
)


def stat_signature(path: Path) -> tuple[int, int, int, int, int]:
    info = path.stat()
    return (info.st_ino, stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid, info.st_mtime_ns)


def verify_apache(fixture: Path) -> None:
    site_text = SITE.read_text(encoding="utf-8")
    site_text = re.sub(
        r"(?m)^([ \t]*SSLCertificateFile) .*",
        rf'\1 "{fixture / "fixture.pem"}"',
        site_text,
    )
    site_text = re.sub(
        r"(?m)^([ \t]*SSLCertificateKeyFile) .*",
        rf'\1 "{fixture / "fixture.key"}"',
        site_text,
    )
    (fixture / "site.conf").write_text(site_text, encoding="utf-8")

    lines = [
        f'ServerRoot "{fixture}"',
        f'DefaultRuntimeDir "{fixture}"',
        f'ErrorLog "{fixture / "apache-error.log"}"',
        "ServerName localhost",
    ]
    for module in APACHE_MODULES:
        lines.append(f"LoadModule {module}_module /usr/lib/apache2/modules/mod_{module}.so")
    lines.append(f'Include "{fixture / "site.conf"}"')
    apache_conf = fixture / "apache.conf"
    apache_conf.write_text("\n".join(lines) + "\n", encoding="utf-8")
    subprocess.run(["/usr/sbin/apache2", "-t", "-f", str(apache_conf)], check=True)


def install_stage4(
    repo: Path,
    node_dir: Path,
    build: Path,
    port: str,
    *,
    capture: bool = False,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(build / "dc24h-install-support"), "stage4-install", "--source", str(repo), str(node_dir), str(build), port],
        text=True,
        capture_output=capture,
        check=False,
    )


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if os.geteuid() != 0:
        return 1
    if (
        os.environ.get("GITHUB_ACTIONS") != "true"
        or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"
    ):
        print("Stage IV installer fixture requires a disposable GitHub-hosted runner", file=sys.stderr)
        return 2
    if len(args) != 2:
        return 2

    node_dir = Path(os.path.realpath(args[0]))
    build = Path(os.path.realpath(args[1]))
    repo = Path(__file__).resolve().parents[1]

    if SITE.exists() or SITE.is_symlink() or ENABLED.exists() or ENABLED.is_symlink():
        return 1

    with tempfile.TemporaryDirectory() as tmp:
        fixture = Path(tmp)
        with (fixture / "openssl.log").open("wb") as log:
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-days",
                    "1",
                    "-subj",
                    "/CN=stage4-install.test",
                    "-out",
                    str(fixture / "fixture.pem"),
                    "-keyout",
                    str(fixture / "fixture.key"),
                ],
                stdout=log,
                stderr=subprocess.STDOUT,
                check=True,
            )
        os.chmod(fixture / "fixture.key", 0o600)

        # Start with a reviewed Ubuntu site of its own, including mode and custom TLS paths.
        example_conf = repo / "config" / "apache2-webadmin-public.conf.example"
        ubuntu_text = example_conf.read_text(encoding="utf-8")
        ubuntu_text = ubuntu_text.replace(":7278", ":7178")
        ubuntu_text = re.sub(r"(?m)^Listen 7278$", "Listen 7178", ubuntu_text)
        ubuntu_text = ubuntu_text.replace(
            "/etc/letsencrypt/live/server-747585786.dc24h.eu/",
            "/etc/dc24h/tls/current/",
            1,
        )
        ubuntu_text += "\n# Existing operator configuration\n"
        ubuntu_conf = fixture / "ubuntu.conf"
        ubuntu_conf.write_text(ubuntu_text, encoding="utf-8")
        subprocess.run(["install", "-m", "0640", str(ubuntu_conf), str(SITE)], check=True)
        before = stat_signature(SITE)

        for _ in range(2):
            res = install_stage4(repo, node_dir, build, "7178")
            if res.returncode != 0:
                return res.returncode
        assert filecmp.cmp(SITE, ubuntu_conf, shallow=False)
        assert stat_signature(SITE) == before
        verify_apache(fixture)

        mismatch = install_stage4(repo, node_dir, build, "7278", capture=True)
        if mismatch.returncode == 0:
            print("Installer accepted the Debian port with the existing Ubuntu vhost", file=sys.stderr)
            return 1
        combined = mismatch.stdout + mismatch.stderr
        assert "Stage IV Apache site does not match the selected Origin" in combined
        assert filecmp.cmp(SITE, ubuntu_conf, shallow=False)
        assert stat_signature(SITE) == before
        print("PASS Ubuntu 7178 install, reinstall and mismatch refusal preserved bytes and metadata")

        ubuntu_original = fixture / "ubuntu-original.conf"
        os.replace(SITE, ubuntu_original)
        failed_bin = fixture / "failed-node" / "bin"
        failed_bin.mkdir(parents=True, exist_ok=True)
        os.symlink(node_dir / "bin" / "node", failed_bin / "node")
        fake_npm = failed_bin / "npm"
        fake_npm.write_text("#!/bin/sh\nexit 27\n", encoding="utf-8")
        os.chmod(fake_npm, 0o755)
        failed = install_stage4(repo, fixture / "failed-node", build, "7278")
        assert failed.returncode == 27
        assert not SITE.exists() and not SITE.is_symlink()
        print("PASS failed installation left no new Apache configuration")

        res = install_stage4(repo, node_dir, build, "7278")
        if res.returncode != 0:
            return res.returncode
        assert filecmp.cmp(SITE, example_conf, shallow=False)
        verify_apache(fixture)
        print("PASS the explicit historical Debian 7278 site is valid Apache configuration")

        # Restore only the original fixture site. The separate database fixture checks
        # recovery of the matching private configuration, accounts and sessions.
        os.replace(ubuntu_original, SITE)
        assert filecmp.cmp(SITE, ubuntu_conf, shallow=False)
        info = SITE.stat()
        assert (stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid) == (0o640, 0, 0)
        assert not ENABLED.exists() and not ENABLED.is_symlink()
        verify_apache(fixture)
        print("PASS rollback restored the Ubuntu 7178 vhost and left Apache activation unchanged")
    return 0


if __name__ == "__main__":
    sys.exit(main())
