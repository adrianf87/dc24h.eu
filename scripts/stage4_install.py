#!/usr/bin/env python3
"""Install the dedicated Stage IV WebAdmin, bridge, auth units and Apache site."""
import filecmp
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


UNITS = ("dc24h-stage4-webadmin", "dc24h-stage4-bridge", "dc24h-stage4-auth")
UNIT_DIRECTORY = Path("/etc/systemd/system")
TARGET = Path("/opt/dc24h")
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


def check_units(source: Path) -> None:
    for unit in UNITS:
        old = f"dc24h-twilight-{unit.removeprefix('dc24h-')}.service"
        active = systemctl_show("ActiveState", old, f"Cannot read the state of {old}")
        if active != "inactive":
            refuse(f"Stop {old} before installing replacement units")
        enabled = systemctl_show("UnitFileState", old, f"Cannot read the enablement of {old}")
        if enabled in ("disabled", "masked"):
            pass
        elif enabled == "":
            load = systemctl_show("LoadState", old, f"Cannot read the load state of {old}")
            if load != "not-found":
                refuse(f"Disable or retire {old} before installation")
        else:
            refuse(f"Disable or retire {old} before installation")

        name = f"{unit}.service"
        destination = UNIT_DIRECTORY / name
        active = systemctl_show("ActiveState", name, f"Cannot read the state of {name}")
        if active != "inactive":
            refuse(f"Stop {name} before installing replacement units")
        fragment = systemctl_show("FragmentPath", name, f"Cannot read the installed path of {name}")
        dropins = systemctl_show("DropInPaths", name, f"Cannot read drop-ins for {name}")
        if dropins:
            refuse(f"Review the existing drop-ins for {name}")
        if fragment and fragment != str(destination):
            refuse(f"Review the existing unit {fragment}")
        example = source / "config" / f"{name}.example"
        if destination.is_symlink() or (
            destination.exists() and not filecmp.cmp(example, destination, shallow=False)
        ):
            refuse(f"Refusing to replace existing unit {destination}")


def install_unit_files(source: Path) -> None:
    for unit in UNITS:
        example = source / "config" / f"{unit}.service.example"
        destination = UNIT_DIRECTORY / f"{unit}.service"
        if not destination.exists() and not destination.is_symlink():
            # Publish only complete unit files, with no replacement if a unit
            # appears between preflight and install.
            fd, staging_name = tempfile.mkstemp(prefix=".dc24h-stage4.", dir=UNIT_DIRECTORY)
            os.close(fd)
            staging = Path(staging_name)
            try:
                run_checked(["install", "-m", "0644", str(example), str(staging)])
                os.link(staging, destination)
            finally:
                if staging.exists() or staging.is_symlink():
                    staging.unlink()
        if destination.is_symlink() or not filecmp.cmp(example, destination, shallow=False):
            refuse(f"Refusing to use unexpected unit {destination}")


def configure_msmtp_apparmor() -> None:
    # Debian's optional msmtp AppArmor profile needs this single service-owned path.
    profile = Path("/etc/apparmor.d/usr.bin.msmtp")
    local_policy = Path("/etc/apparmor.d/local/usr.bin.msmtp")
    rule = "owner /var/lib/dc24h-stage4/.msmtprc r,"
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
    manifest: list[dict[str, object]] = [
        {"component": "runtime", "installed_path": str(TARGET / "node24" / "bin" / "node"),
         "source_path": str(node), "is_secret": False},
        *(
            {"component": "hub", "installed_path": str(TARGET / "bin" / program),
             "source_path": f"build/{program}", "is_secret": False}
            for program in ("dc24h", "dc24h-owner", "dc24h-account-admin")
        ),
        {"component": "script", "installed_path": "/usr/local/sbin/dc24h-stage4-init",
         "source_path": "scripts/dc24h_stage4_init.py", "is_secret": False},
        {"component": "script", "installed_path": str(TARGET / "scripts" / "stage4_webadmin_bridge.py"),
         "source_path": "scripts/stage4_webadmin_bridge.py", "is_secret": False},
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
            for asset in ("index.html", "panel.css", "panel.js", "panel-react.js")
        ),
        {"component": "config", "installed_path": "/etc/sysusers.d/dc24h-stage4-webadmin.conf",
         "source_path": "config/dc24h-stage4-webadmin.sysusers.example", "is_secret": False},
        *(
            {"component": "systemd", "installed_path": str(UNIT_DIRECTORY / f"{unit}.service"),
             "source_path": f"config/{unit}.service.example", "is_secret": False}
            for unit in UNITS
        ),
        {"component": "apache", "installed_path": "/etc/apache2/sites-available/dc24h-stage4-webadmin.conf",
         "source_path": "config/apache2-webadmin-public.conf.example", "is_secret": False},
    ]
    return manifest


def main(argv: list[str] | None = None) -> int:
    raw_args = list(sys.argv[1:] if argv is None else argv)
    manifest_out: Path | None = None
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
        args.append(raw_args[idx])
        idx += 1
    if os.geteuid() != 0 or len(args) not in (3, 7) or (scheme == "http" and len(args) != 7):
        print(
            "Usage: stage4_install.py [--manifest-out PATH] [--scheme http|https] NODE24_DIRECTORY CMAKE_BUILD_DIRECTORY PUBLIC_PORT "
            "[HOSTNAME BIND_IPV4 FULLCHAIN PRIVATE_KEY]",
            file=sys.stderr,
        )
        return 2

    node_dir = Path(os.path.realpath(args[0]))
    build = Path(os.path.realpath(args[1]))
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
    check_units(source)

    build_env = os.environ.copy()
    build_env["PATH"] = f"{node_dir / 'bin'}:/usr/bin:/bin"
    webadmin_dir = source / "webadmin"
    run_checked(["npm", "ci", "--no-audit", "--no-fund"], cwd=webadmin_dir, env=build_env)
    run_checked(["npm", "run", "typecheck"], cwd=webadmin_dir, env=build_env)
    run_checked(["npm", "run", "build:public:ci"], cwd=webadmin_dir, env=build_env)
    run_checked(["npm", "run", "build:stage4-init"], cwd=webadmin_dir, env=build_env)

    check_units(source)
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
    for program in ("dc24h", "dc24h-owner", "dc24h-account-admin"):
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
        str(source / "webadmin" / "public-stage4" / "index.html"),
        str(source / "webadmin" / "public-stage4" / "panel.css"),
        str(source / "webadmin" / "public-stage4" / "panel.js"),
        str(source / "webadmin" / "public-stage4" / "panel-react.js"),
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

    install_unit_files(source)

    # Check the Stage IV units themselves; unrelated host units can emit warnings
    # (for example obsolete CPUAccounting= on newer systemd releases).
    # Ubuntu 22.04 ships systemd 249 and does not have --recursive-errors.
    print("Stage IV: verifying installed systemd units")
    help_proc = subprocess.run(["systemd-analyze", "--help"], text=True, capture_output=True, check=False)
    unit_paths = [
        str(UNIT_DIRECTORY / "dc24h-stage4-webadmin.service"),
        str(UNIT_DIRECTORY / "dc24h-stage4-bridge.service"),
        str(UNIT_DIRECTORY / "dc24h-stage4-auth.service"),
    ]
    if "--recursive-errors=" in (help_proc.stdout + help_proc.stderr):
        run_checked(["systemd-analyze", "--recursive-errors=no", "verify", *unit_paths])
    else:
        run_checked(["systemd-analyze", "verify", *unit_paths])

    print("Stage IV: reloading systemd manager")
    run_checked(["systemctl", "daemon-reload"])

    configure_msmtp_apparmor()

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
        if policy.is_file() and not policy.is_symlink() and "owner /var/lib/dc24h-stage4/.msmtprc r," in policy.read_text(encoding="utf-8", errors="replace"):
            manifest.append({"component": "config", "installed_path": str(policy),
                             "source_path": "generated:msmtp-apparmor-policy", "is_secret": False})
        manifest_out.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
