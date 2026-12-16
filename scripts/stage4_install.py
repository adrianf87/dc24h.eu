#!/usr/bin/env python3
"""Install hub and WebAdmin programs, runtime assets and the Apache site."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from functools import lru_cache
from types import SimpleNamespace


# The existing orchestration speaks JSON to the build's native installer tool.
SOURCE = Path(__file__).resolve().parents[1]
UNIT = "dc24h.eu.service"
SPLIT_UNITS = ("dc24h-stage3-adcs.service", "dc24h-stage4-auth.service",
               "dc24h-stage4-bridge.service", "dc24h-stage4-webadmin.service")
MANAGED_UNITS = (UNIT, *SPLIT_UNITS)
DEFAULT_HUB_NAME = "dc24h.eu"
DEFAULT_HUB_DESCRIPTION = "Direct Connect hub"
MAX_HUB_NAME_BYTES = 64
HOME_BASE = Path("/var/lib/dc24h.eu")
CERTBOT_LIVE = Path("/etc/letsencrypt/live")
CERTIFICATE_FILES = ("fullchain.pem", "privkey.pem")
CERTIFICATE_TARGETS = ("hub", "webadmin")

_support_build = None
_support_override = None


class CertificateError(ValueError):
    pass


@lru_cache(maxsize=1)
def support_binary():
    global _support_build
    if _support_override:
        return _support_override
    if path := os.environ.get("DC24H_INSTALL_SUPPORT"):
        return Path(path).resolve(strict=True)
    build = tempfile.TemporaryDirectory(prefix="dc24h-installer-")
    try:
        for command in (
            ["cmake", "-S", str(SOURCE / "src/operations/installer"), "-B", build.name,
             "-DCMAKE_BUILD_TYPE=Release"],
            ["cmake", "--build", build.name, "--parallel", "2", "--target", "dc24h-install-support"],
        ):
            result = subprocess.run(command, capture_output=True, text=True, check=False)
            if result.returncode:
                raise ValueError("Cannot build dc24h installer support:\n" + result.stderr.strip())
    except BaseException:
        build.cleanup()
        raise
    _support_build = build
    return Path(build.name) / "dc24h-install-support"


def installer_call(operation, *args):
    result = subprocess.run([str(support_binary()), operation], input=json.dumps(args), capture_output=True,
                            text=True, check=False, timeout=10)
    if result.returncode:
        error = CertificateError if operation.startswith("certificate-") else ValueError
        raise error(result.stderr.strip() or "dc24h installer support failed")
    return json.loads(result.stdout)


def install_paths(value=None):
    info = installer_call("install-paths", value)
    paths = {name: Path(path) if path is not None else None
             for name, path in info.items() if name != "managed_trees"}
    paths["managed_trees"] = tuple(map(Path, info["managed_trees"]))
    return SimpleNamespace(**paths, check_home=lambda *, create=False:
                           installer_call("check-home", value, create) if value is not None else None)


def valid_hub_name(value):
    return installer_call("valid-hub-name", value)


def default_hub_name(value):
    return installer_call("default-hub-name", value)


def default_hub_home(value):
    return installer_call("default-hub-home", value)


def valid_hub_home(value):
    return installer_call("valid-hub-home", value)


def release_features(source):
    return installer_call("release-features", str(source))


def programs_for_release(source):
    return tuple(installer_call("release-services", str(source))["programs"])


def units_for_release(source):
    return tuple(installer_call("release-services", str(source))["units"])


def webadmin_ready():
    return installer_call("webadmin-ready")


def lineage_path(directory):
    return Path(installer_call("certificate-lineage", directory))


class CertificateStore:
    def __init__(self, path):
        self.path = path
        self.settings = path / "settings.json"

    def current(self, target):
        return self.path / target / "current"

    def domains(self):
        return installer_call("certificate-domains", str(self.path))

    def selection(self, target, domain):
        return installer_call("certificate-selection", str(self.path), target, domain)

    def import_files(self, target, domain, chain, key, mode):
        installer_call("certificate-import", str(self.path), target, domain, chain, key, mode or "")

    def save_domains(self, domains):
        installer_call("certificate-save-domains", str(self.path), domains)

UNIT_DIRECTORY = Path("/etc/systemd/system")
TARGET = Path("/opt/dc24h")
PUBLIC_ASSETS = ("index.html", "panel.css", "panel.js", "panel-react.js", "zasady.html")
APACHE_SITE_JS = r"""
import { pathToFileURL } from "node:url";
const [source, port, mode, hostname, bindAddress, certificate, privateKey, scheme] = process.argv.slice(2);
const { approvedStage4Origin, prepareStage4ApacheSite, webAdminOrigin } =
  await import(pathToFileURL(source + "/webadmin/server/stage4-apache-site.ts"));
try {
  const custom = hostname || bindAddress || certificate || privateKey;
  const origin = custom ? webAdminOrigin(hostname, port, scheme) : approvedStage4Origin(port);
  if (!origin) throw Error(custom ? "Invalid WebAdmin hostname or port" :
    "Select Stage IV public port 7178 (Ubuntu) or 7278 (historical Debian)");
  const state = prepareStage4ApacheSite(origin, source + "/config/apache2-webadmin-public.conf.example",
    mode === "publish", undefined, custom ? { bindAddress, certificate, privateKey } : undefined);
  if (mode === "publish") console.log(`Stage IV: Apache site ${state} for ${origin}`);
} catch (error) {
  console.error("Stage IV: " + error.message);
  process.exitCode = 1;
}
"""


def refuse(message: str) -> None:
    print(message, file=sys.stderr)
    sys.exit(2)


def run_checked(cmd: list[str], *, cwd: Path | None = None, env: dict[str, str] | None = None) -> None:
    result = subprocess.run(cmd, cwd=cwd, env=env, check=False)
    if result.returncode != 0:
        sys.exit(result.returncode)


def systemctl_show(prop: str, unit: str, error_message: str) -> str:
    result = subprocess.run(
        ["systemctl", "show", "-p", prop, "--value", unit],
        text=True,
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        refuse(error_message)
    return result.stdout.strip()


def apache_site(
    node: Path,
    source: Path,
    public_port: str,
    mode: str,
    webadmin_host: str,
    webadmin_bind: str,
    certificate: str,
    private_key: str,
    scheme: str = "https",
) -> None:
    result = subprocess.run(
        [
            str(node),
            "--input-type=module",
            "-",
            str(source),
            public_port,
            mode,
            webadmin_host,
            webadmin_bind,
            certificate,
            private_key,
            scheme,
        ],
        input=APACHE_SITE_JS,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        sys.exit(result.returncode)


def check_units() -> None:
    predecessors = ("dc24h.service", "dc24h-twilight.service",
                    *(unit.replace("dc24h-", "dc24h-twilight-", 1) for unit in MANAGED_UNITS[1:]))
    for unit in (*MANAGED_UNITS, *predecessors):
        if systemctl_show("ActiveState", unit, f"Cannot read the state of {unit}") != "inactive":
            refuse(f"Stop {unit} before installing replacement programs")


def configure_msmtp_apparmor(configuration: Path) -> None:
    # Debian's optional msmtp AppArmor profile needs this single service-owned path.
    profile = Path("/etc/apparmor.d/usr.bin.msmtp")
    local_policy = Path("/etc/apparmor.d/local/usr.bin.msmtp")
    rule = f"owner {configuration} r,"
    print("Stage IV: reviewing optional msmtp AppArmor profile")
    # The disposable GitHub-hosted matrix validates the packaged installation,
    # not the GitHub image's host-wide AppArmor policy. Leave that host policy
    # untouched; this exception requires BOTH runner identity markers explicitly
    # passed through sudo by the workflow. Debian VPS and self-hosted deployments
    # are never exempt from installing/reloading an active msmtp policy.
    if (
        os.environ.get("GITHUB_ACTIONS") == "true"
        and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
    ):
        print("Stage IV: hosted CI: no host AppArmor policy changes")
    elif profile.is_file() and shutil.which("apparmor_parser"):
        run_checked(["install", "-d", "-m", "0755", "/etc/apparmor.d/local"])
        if local_policy.is_symlink() or (local_policy.exists() and
                (not local_policy.is_file() or local_policy.stat().st_uid != 0)):
            refuse("Unsafe local msmtp AppArmor policy")
        existing_lines = (
            local_policy.read_text(encoding="utf-8", errors="replace").splitlines()
            if local_policy.exists()
            else []
        )
        if rule not in existing_lines:
            with local_policy.open("a", encoding="utf-8") as handle:
                handle.write(f"\n{rule}\n")
        disabled = Path("/etc/apparmor.d/disable/usr.bin.msmtp")
        if (
            Path("/sys/kernel/security/apparmor").is_dir()
            and not disabled.exists()
            and not disabled.is_symlink()
        ):
            reload_result = subprocess.run(
                ["apparmor_parser", "-r", str(profile)],
                check=False,
            )
            if reload_result.returncode != 0:
                print("Stage IV: failed to reload active msmtp AppArmor profile", file=sys.stderr)
                sys.exit(1)
        print("Stage IV: msmtp AppArmor policy installed")


def planned_manifest(source: Path, node: Path) -> list[dict[str, object]]:
    sql_files = sorted(str(p) for p in (source / "database" / "stage4").glob("*.sql"))
    units = units_for_release(source)
    manifest: list[dict[str, object]] = [
        {"component": "runtime", "installed_path": str(TARGET / "node24" / "bin" / "node"),
         "source_path": str(node), "is_secret": False},
        *(
            {"component": "hub", "installed_path": str(TARGET / "bin" / program),
             "source_path": f"build/{program}", "is_secret": False}
            for program in programs_for_release(source)
        ),
        {"component": "script", "installed_path": "/usr/local/sbin/dc24h-stage4-init",
         "source_path": "scripts/dc24h_stage4_init.py", "is_secret": False},
        {"component": "script", "installed_path": str(TARGET / "scripts" / "stage4_webadmin_bridge.py"),
         "source_path": "scripts/stage4_webadmin_bridge.py", "is_secret": False},
        {"component": "script", "installed_path": str(TARGET / "scripts" / "stage4_maxminddb.py"),
         "source_path": "scripts/stage4_maxminddb.py", "is_secret": False},
        *(
            {"component": "database", "installed_path": str(TARGET / "database" / "stage4" / Path(sql_file).name),
             "source_path": f"database/stage4/{Path(sql_file).name}", "is_secret": False}
            for sql_file in sql_files
        ),
        {"component": "webadmin", "installed_path": str(TARGET / "webadmin" / "dist" / "public-main.mjs"),
         "source_path": "webadmin/dist/public-main.mjs", "is_secret": False},
        {"component": "webadmin", "installed_path": str(TARGET / "webadmin" / "dist" / "stage4-init.mjs"),
         "source_path": "webadmin/dist/stage4-init.mjs", "is_secret": False},
        {"component": "webadmin", "installed_path": str(TARGET / "webadmin" / "package.json"),
         "source_path": "webadmin/package.json", "is_secret": False},
        {"component": "webadmin", "installed_path": str(TARGET / "webadmin" / "package-lock.json"),
         "source_path": "webadmin/package-lock.json", "is_secret": False},
        *(
            {"component": "webadmin", "installed_path": f"/usr/local/share/dc24h/stage4/{asset}",
             "source_path": f"webadmin/public-stage4/{asset}", "is_secret": False}
            for asset in PUBLIC_ASSETS
        ),
        {"component": "config", "installed_path": "/etc/sysusers.d/dc24h-stage4-webadmin.conf",
         "source_path": "config/dc24h-stage4-webadmin.sysusers.example", "is_secret": False},
        {"component": "apache", "installed_path": "/etc/apache2/sites-available/dc24h-stage4-webadmin.conf",
         "source_path": "config/apache2-webadmin-public.conf.example", "is_secret": False},
    ]
    if units == (UNIT,):
        if "dc24h-service" not in programs_for_release(source):
            manifest.append({"component": "script", "installed_path": str(TARGET / "scripts/dc24h_service.py"),
                             "source_path": "scripts/dc24h_service.py", "is_secret": False})
        if (source / "scripts/dc24h_certificates.py").is_file():
            manifest.append({"component": "script", "installed_path": str(TARGET / "scripts/dc24h_certificates.py"),
                             "source_path": "scripts/dc24h_certificates.py", "is_secret": False})
    else:
        manifest.extend({"component": "systemd", "installed_path": str(UNIT_DIRECTORY / unit),
                         "source_path": f"config/{unit}.example", "is_secret": False} for unit in units[1:])
    return manifest


def main(argv: list[str] | None = None) -> int:
    global _support_override
    raw_args = list(sys.argv[1:] if argv is None else argv)
    manifest_out: Path | None = None
    hub_home: str | None = None
    scheme = "https"
    args: list[str] = []
    idx = 0
    while idx < len(raw_args):
        if raw_args[idx] == "--manifest-out":
            if idx + 1 >= len(raw_args) or manifest_out is not None:
                refuse("Invalid --manifest-out option")
            manifest_out = Path(raw_args[idx + 1])
            idx += 2
            continue
        if raw_args[idx] == "--scheme":
            if idx + 1 >= len(raw_args) or raw_args[idx + 1] not in ("http", "https"):
                refuse("Invalid --scheme option")
            scheme = raw_args[idx + 1]
            idx += 2
            continue
        if raw_args[idx] == "--hub-home":
            if idx + 1 >= len(raw_args) or hub_home is not None:
                refuse("Invalid --hub-home option")
            hub_home = raw_args[idx + 1]
            idx += 2
            continue
        args.append(raw_args[idx])
        idx += 1
    if os.geteuid() != 0 or len(args) not in (3, 7) or (scheme == "http" and len(args) != 7):
        print(
            "Usage: stage4_install.py [--manifest-out PATH] [--scheme http|https] [--hub-home PATH] NODE24_DIRECTORY CMAKE_BUILD_DIRECTORY PUBLIC_PORT "
            "[HOSTNAME BIND_IPV4 FULLCHAIN PRIVATE_KEY]",
            file=sys.stderr,
        )
        return 2

    build = Path(os.path.realpath(args[1]))
    _support_override = build / "dc24h-install-support"
    try:
        paths = install_paths(hub_home)
        paths.check_home()
    except ValueError as error:
        refuse(str(error))
    mail_config = paths.web_mail / ".msmtprc"
    node_dir = Path(os.path.realpath(args[0]))
    public_port = args[2]
    webadmin_host = args[3] if len(args) == 7 else ""
    webadmin_bind = args[4] if len(args) == 7 else ""
    certificate = args[5] if len(args) == 7 else ""
    private_key = args[6] if len(args) == 7 else ""

    source = Path(__file__).resolve().parents[1]
    node = node_dir / "bin" / "node"
    version_proc = subprocess.run([str(node), "--version"], text=True, capture_output=True, check=False)
    if version_proc.returncode != 0 or not version_proc.stdout.strip().startswith("v24."):
        print("Node 24 LTS required", file=sys.stderr)
        return 2

    apache_site(node, source, public_port, "check", webadmin_host, webadmin_bind, certificate, private_key, scheme)
    check_units()

    build_env = os.environ.copy()
    build_env["PATH"] = f"{node_dir / 'bin'}:/usr/bin:/bin"
    webadmin_dir = source / "webadmin"
    run_checked(["npm", "ci", "--no-audit", "--no-fund"], cwd=webadmin_dir, env=build_env)
    run_checked(["npm", "run", "typecheck"], cwd=webadmin_dir, env=build_env)
    run_checked(["npm", "run", "build:public:ci"], cwd=webadmin_dir, env=build_env)
    run_checked(["npm", "run", "build:stage4-init"], cwd=webadmin_dir, env=build_env)

    check_units()
    apache_site(node, source, public_port, "check", webadmin_host, webadmin_bind, certificate, private_key, scheme)

    run_checked([
        "install",
        "-d",
        "-m",
        "0755",
        str(TARGET / "bin"),
        str(TARGET / "node24" / "bin"),
        str(TARGET / "scripts"),
        str(TARGET / "database" / "stage4"),
        str(TARGET / "webadmin" / "dist"),
        "/usr/local/share/dc24h/stage4",
        "/etc/sysusers.d",
    ])
    run_checked(["install", "-m", "0755", str(node), str(TARGET / "node24" / "bin" / "node")])
    for program in programs_for_release(source):
        run_checked(["install", "-m", "0755", str(build / program), str(TARGET / "bin" / program)])

    run_checked([
        "install",
        "-m",
        "0755",
        str(source / "scripts" / "dc24h_stage4_init.py"),
        "/usr/local/sbin/dc24h-stage4-init",
    ])
    run_checked([
        "install",
        "-m",
        "0644",
        str(source / "scripts" / "stage4_webadmin_bridge.py"),
        str(source / "scripts" / "stage4_maxminddb.py"),
        f"{TARGET / 'scripts'}/",
    ])
    sql_files = sorted(str(p) for p in (source / "database" / "stage4").glob("*.sql"))
    if not sql_files:
        refuse("No Stage IV SQL migrations found")
    run_checked(["install", "-m", "0644", *sql_files, f"{TARGET / 'database' / 'stage4'}/"])
    run_checked([
        "install",
        "-m",
        "0644",
        str(source / "webadmin" / "dist" / "public-main.mjs"),
        str(source / "webadmin" / "dist" / "stage4-init.mjs"),
        f"{TARGET / 'webadmin' / 'dist'}/",
    ])
    run_checked([
        "install",
        "-m",
        "0644",
        str(source / "webadmin" / "package.json"),
        str(source / "webadmin" / "package-lock.json"),
        f"{TARGET / 'webadmin'}/",
    ])
    run_checked(
        ["npm", "ci", "--omit=dev", "--no-audit", "--no-fund"],
        cwd=TARGET / "webadmin",
        env=build_env,
    )
    run_checked([
        "install",
        "-m",
        "0644",
        *(str(source / "webadmin" / "public-stage4" / asset) for asset in PUBLIC_ASSETS),
        "/usr/local/share/dc24h/stage4/",
    ])
    run_checked([
        "install",
        "-m",
        "0644",
        str(source / "config" / "dc24h-stage4-webadmin.sysusers.example"),
        "/etc/sysusers.d/dc24h-stage4-webadmin.conf",
    ])
    run_checked(["systemd-sysusers", "/etc/sysusers.d/dc24h-stage4-webadmin.conf"])

    configure_msmtp_apparmor(mail_config)

    # Leave an existing vhost untouched. Publish a fresh site only after the rest
    # of the installation succeeds, without enabling or reloading Apache.
    apache_site(node, source, public_port, "publish", webadmin_host, webadmin_bind, certificate, private_key, scheme)

    if manifest_out is not None:
        manifest = planned_manifest(source, node)
        npm_root = TARGET / "webadmin" / "node_modules"
        for root, dirs, names in os.walk(npm_root, followlinks=False):
            dirs.sort()
            for name in sorted(names + [d for d in dirs if (Path(root) / d).is_symlink()]):
                path = Path(root) / name
                if path.is_symlink() or path.is_file():
                    manifest.append({
                        "component": "webadmin", "installed_path": str(path),
                        "source_path": "generated:npm-ci-link" if path.is_symlink() else "generated:npm-ci-omit-dev",
                        "is_secret": False,
                    })
        policy = Path("/etc/apparmor.d/local/usr.bin.msmtp")
        if (policy.is_file() and not policy.is_symlink()
                and f"owner {mail_config} r," in policy.read_text(encoding="utf-8", errors="replace").splitlines()):
            manifest.append({"component": "config", "installed_path": str(policy),
                             "source_path": "generated:msmtp-apparmor-policy", "is_secret": False})
        manifest_out.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
