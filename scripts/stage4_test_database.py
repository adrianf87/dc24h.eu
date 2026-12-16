#!/usr/bin/env python3
"""Disposable MariaDB, C++ API and loopback HTTP Stage IV integration fixture.

No external SMTP or host ports are used.
"""
import filecmp
import grp
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time



BOOTSTRAP = Path("/etc/dc24h/stage4-webadmin-bootstrap-ci.env")
STATE = Path("/etc/dc24h/stage4-test")
LINK = Path("/etc/dc24h/stage4-webadmin-bootstrap-ci-link.env")
INVALID = Path("/etc/dc24h/stage4-webadmin-bootstrap-ci-invalid.env")


def read_os_release() -> dict[str, str]:
    values: dict[str, str] = {}
    for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key] = value.strip().strip('"').strip("'")
    return values


def dirs_identical(left: Path, right: Path) -> bool:
    cmp = filecmp.dircmp(left, right)
    if cmp.left_only or cmp.right_only or cmp.diff_files or cmp.funny_files:
        return False
    return all(dirs_identical(left / sub, right / sub) for sub in cmp.common_dirs)


def stop_process(proc: subprocess.Popen[bytes] | None) -> None:
    if proc is None:
        return
    try:
        proc.terminate()
    except OSError:
        pass
    try:
        proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
            proc.wait(timeout=5)
        except OSError:
            pass


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    args = sys.argv[1:] if argv is None else argv
    if os.geteuid() != 0:
        return 1

    public_port = args[0] if len(args) == 1 else ""
    if public_port == "7178":
        other_port = "7278"
    elif public_port == "7278":
        other_port = "7178"
    else:
        print("Usage: stage4_test_database.py PUBLIC_PORT (7178 or 7278)", file=sys.stderr)
        return 2

    repo = Path(__file__).resolve().parents[1]
    metadata = subprocess.run(
        ["/opt/dc24h/bin/dc24h-install-support", "release-metadata"],
        input=json.dumps([str(repo)]), text=True, capture_output=True, check=True,
    )
    expected_schema_version = json.loads(metadata.stdout)["db_schema_version"]
    fixture_nonce = secrets.token_hex(8)
    scratch = Path(f"/run/stage4-fixture-{fixture_nonce}")
    mysql_exec: list[str] = []
    mysql_user_arg: list[str] = ["--user=mysql"]

    # Ubuntu 26.04 ships MariaDB 11.8 with an enforcing confinement profile for
    # /var/lib/mariadb. Keep this disposable database *inside* that confined
    # directory; never disable or change the host confinement policy. Only hosted
    # CI may use this fixture exception, never a production or self-hosted runner.
    if (
        os.environ.get("GITHUB_ACTIONS") == "true"
        and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
    ):
        os_release = read_os_release()
        if os_release.get("ID") == "ubuntu" and os_release.get("VERSION_ID") == "26.04":
            mariadb_dir = Path("/var/lib/mariadb")
            if not mariadb_dir.is_dir() or mariadb_dir.is_symlink():
                print("Ubuntu 26.04 MariaDB confined directory missing or unsafe", file=sys.stderr)
                return 1
            scratch = Path(f"/var/lib/mariadb/stage4-fixture-{fixture_nonce}")
            # Run the bootstrap and daemon as mysql from the outset. MariaDB
            # 11.8's Ubuntu confinement profile does not grant in-daemon setuid,
            # setgid or dac_override needed when a root daemon drops privileges.
            # setpriv changes credentials before exec, outside that profile.
            mysql_exec = ["setpriv", "--reuid=mysql", "--regid=mysql", "--init-groups"]
            mysql_user_arg = []

    for path in (BOOTSTRAP, STATE, LINK, INVALID):
        if path.exists() or path.is_symlink():
            print("Stage IV disposable configuration already exists", file=sys.stderr)
            return 1

    subprocess.run(["install", "-d", "-m", "0755", str(scratch)], check=True)
    subprocess.run(["install", "-d", "-m", "0700", "-o", "mysql", "-g", "mysql", str(scratch / "db")], check=True)
    subprocess.run(["install", "-d", "-m", "0700", "/etc/dc24h"], check=True)

    api_runtime = None
    native_proc: subprocess.Popen[bytes] | None = None
    db_proc: subprocess.Popen[bytes] | None = None
    socket_path = scratch / "mysqld.sock"
    runtime_socket = Path(f"/run/mysqld/stage4-fixture-{fixture_nonce}.sock")

    def sql(*sql_args: str, input_bytes: bytes | None = None) -> str:
        proc = subprocess.run(
            ["mariadb", "--no-defaults", "-S", str(socket_path), "-u", "root", *sql_args],
            input=input_bytes,
            capture_output=True,
            check=True,
        )
        return proc.stdout.decode("utf-8").strip()

    def start_database() -> subprocess.Popen[bytes]:
        proc = subprocess.Popen(
            [
                *mysql_exec,
                "mariadbd",
                "--no-defaults",
                *mysql_user_arg,
                f"--datadir={scratch / 'db'}",
                "--skip-networking",
                f"--socket={socket_path}",
                f"--pid-file={scratch / 'db' / 'mariadb.pid'}",
                f"--log-error={scratch / 'db' / 'mariadb.log'}",
            ]
        )
        for _ in range(50):
            ping = subprocess.run(
                ["mariadb-admin", "--no-defaults", "-S", str(socket_path), "-u", "root", "ping"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            if ping.returncode == 0:
                return proc
            time.sleep(0.2)
        print("Disposable MariaDB startup failed", file=sys.stderr)
        stop_process(proc)
        sys.exit(1)

    try:
        if mysql_exec and mysql_exec[0] == "setpriv":
            # Bootstrap and data remain under the Ubuntu 26.04 MariaDB confinement,
            # while the local socket respects both confinement and Stage IV's strict
            # /run/.../*.sock bootstrap schema. Never change the production validator.
            if Path("/run/mysqld").is_symlink():
                print("Unsafe MariaDB runtime directory", file=sys.stderr)
                return 1
            subprocess.run(["install", "-d", "-m", "0755", "-o", "mysql", "-g", "mysql", "/run/mysqld"], check=True)
            socket_path = runtime_socket

        # The socket is reachable only over the local file system, on an isolated datadir.
        os.chmod(scratch, 0o775)
        os.chown(scratch, -1, grp.getgrnam("mysql").gr_gid)

        bootstrap_log = scratch / "db-bootstrap.log"
        with bootstrap_log.open("wb") as log_file:
            init_res = subprocess.run(
                [
                    *mysql_exec,
                    "mariadb-install-db",
                    "--no-defaults",
                    *mysql_user_arg,
                    f"--datadir={scratch / 'db'}",
                    "--skip-test-db",
                ],
                stdout=log_file,
                stderr=subprocess.STDOUT,
                check=False,
            )
        if init_res.returncode != 0:
            print("Disposable MariaDB initialization failed on the selected Ubuntu image", file=sys.stderr)
            # No credentials exist yet. Report a bounded excerpt for CI diagnosis.
            lines = bootstrap_log.read_text(encoding="utf-8", errors="replace").splitlines()
            for line in lines[:20]:
                print(line, file=sys.stderr)
            for line in lines[-25:]:
                print(line, file=sys.stderr)
            return 1

        db_proc = start_database()

        admin_password = secrets.token_hex(24)
        admin_email = "owner-fixture@example.test"
        template = (repo / "config" / "stage4-webadmin-bootstrap.env.example").read_text(encoding="utf-8")
        replacements = [
            (r"(?m)^MARIADB_SOCKET=.*", f"MARIADB_SOCKET={socket_path}"),
            (r"(?m)^WEBADMIN_PUBLIC_PORT=.*", f"WEBADMIN_PUBLIC_PORT={public_port}"),
            (r"(?m)^ADMIN_EMAIL=.*", f"ADMIN_EMAIL={admin_email.upper()}"),
            (r"(?m)^ADMIN_INITIAL_PASSWORD=$", f"ADMIN_INITIAL_PASSWORD={admin_password}"),
            (r"(?m)^MARIADB_APP_PASSWORD=$", f"MARIADB_APP_PASSWORD={secrets.token_hex(24)}"),
            (r"(?m)^SMTP_HOST=$", "SMTP_HOST=localhost"),
            (r"(?m)^SMTP_USERNAME=$", "SMTP_USERNAME=fixture@dc24h.eu"),
            (r"(?m)^SMTP_PASSWORD=$", f"SMTP_PASSWORD={secrets.token_hex(24)}"),
        ]
        bootstrap_text = template
        for pattern, replacement in replacements:
            bootstrap_text = re.sub(pattern, lambda _m, r=replacement: r, bootstrap_text)
        BOOTSTRAP.write_text(bootstrap_text, encoding="utf-8")

        os.symlink(BOOTSTRAP, LINK)
        link_res = subprocess.run(
            ["dc24h-stage4-init", "--config", str(LINK)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        LINK.unlink()
        if link_res.returncode == 0:
            print("Bootstrap accepted a symlink", file=sys.stderr)
            return 1

        os.chmod(BOOTSTRAP, 0o644)
        perm_res = subprocess.run(
            ["dc24h-stage4-init", "--config", str(BOOTSTRAP)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        if perm_res.returncode == 0:
            print("Bootstrap accepted unsafe permissions", file=sys.stderr)
            return 1
        os.chmod(BOOTSTRAP, 0o600)

        def reject_bootstrap(pattern: str, replacement: str, expected_text: str) -> None:
            mutated = re.sub(pattern, lambda _m: replacement, BOOTSTRAP.read_text(encoding="utf-8"))
            INVALID.write_text(mutated, encoding="utf-8")
            os.chmod(INVALID, 0o600)
            res = subprocess.run(
                ["dc24h-stage4-init", "--config", str(INVALID)],
                text=True,
                capture_output=True,
                check=False,
            )
            combined = res.stdout + res.stderr
            (scratch / "bootstrap-refusal.log").write_text(combined, encoding="utf-8")
            if res.returncode == 0:
                print("Bootstrap accepted invalid configuration", file=sys.stderr)
                sys.exit(1)
            assert expected_text in combined, f"Expected bootstrap refusal: {expected_text}"
            assert not STATE.exists()

        reject_bootstrap(
            r"(?m)^WEBADMIN_PUBLIC_PORT=.*",
            f"WEBADMIN_PUBLIC_PORT={other_port}",
            "Stage IV Apache site does not match the selected Origin",
        )
        reject_bootstrap(
            r"(?m)^WEBADMIN_PUBLIC_PORT=.*",
            "WEBADMIN_PUBLIC_PORT=443",
            "Invalid bootstrap field WEBADMIN_PUBLIC_PORT",
        )
        reject_bootstrap(
            r"(?m)^WEBADMIN_HOST=.*",
            "WEBADMIN_HOST=foreign.invalid",
            "Invalid bootstrap field WEBADMIN_HOST",
        )
        reject_bootstrap(
            r"(?m)^WEBADMIN_HTTPS=.*",
            "WEBADMIN_HTTPS=false",
            "Invalid bootstrap field WEBADMIN_HTTPS",
        )
        reject_bootstrap(
            r"(?m)^ADMIN_EMAIL=.*",
            "ADMIN_EMAIL=invalid address",
            "Invalid bootstrap field ADMIN_EMAIL",
        )
        print("PASS invalid Apache endpoint and Owner mailbox refused before provisioning")

        subprocess.run(["dc24h-stage4-init", "--config", str(BOOTSTRAP)], check=True)
        subprocess.run(["dc24h-stage4-init", "--config", str(BOOTSTRAP)], check=True)

        # Simulate an already provisioned schema-v3 installation, including old table
        # grants and a crash after the atomic rename but before v4's checksum insert.
        # The fixture is disposable; production downgrade is never supported.
        sql(
            "dc24h_stage4_test",
            "-e",
            """
            RENAME TABLE dc24h_emails TO stage4_emails,
                dc24h_challenges TO stage4_challenges,
                dc24h_registrations TO stage4_registrations,
                dc24h_attempts TO stage4_attempts,
                dc24h_sessions TO stage4_sessions,
                dc24h_audit TO stage4_audit,
                dc24h_recovery TO stage4_recovery,
                dc24h_webadmin_schema_migrations TO stage4_schema_migrations;
            DROP TABLE IF EXISTS dc24h_installed_files, dc24h_installed_releases, dc24h_schema_versions,
                dc24h_webadmin_settings, dc24h_password_resets;
            DELETE FROM stage4_schema_migrations WHERE version>=4;
            """,
        )
        sql("dc24h_stage4_test", "-e", "GRANT SELECT ON dc24h_stage4_test.stage4_emails TO 'dc24h_stage4'@'localhost'")
        sql("dc24h_stage4_test", "-e", "GRANT SELECT ON dc24h_stage4_test.stage4_sessions TO 'dc24h_stage4_auth'@'localhost'")
        assert sql("-N", "dc24h_stage4_test", "-e", "SELECT COUNT(*) FROM stage4_emails WHERE initial_owner=1") == "1"
        subprocess.run(["dc24h-stage4-init", "--config", str(BOOTSTRAP)], check=True)
        assert sql("-N", "dc24h_stage4_test", "-e", "SELECT COUNT(*) FROM dc24h_webadmin_schema_migrations") == "11"
        schema_version = sql(
            "-N", "dc24h_stage4_test", "-e", "SELECT schema_version FROM dc24h_schema_versions WHERE is_current=TRUE",
        )
        assert schema_version == expected_schema_version, (
            f"Expected schema release {expected_schema_version!r}, got {schema_version!r}"
        )
        assert (
            sql(
                "-N",
                "dc24h_stage4_test",
                "-e",
                "SELECT COUNT(*) FROM information_schema.TABLES "
                "WHERE TABLE_SCHEMA='dc24h_stage4_test' AND TABLE_NAME LIKE 'stage4_%'",
            )
            == "0"
        )
        assert (
            sql(
                "-N",
                "-e",
                "SELECT COUNT(*) FROM mysql.tables_priv "
                "WHERE Db='dc24h_stage4_test' AND Table_name LIKE 'stage4_%'",
            )
            == "0"
        )
        assert sql("-N", "dc24h_stage4_test", "-e", "SELECT COUNT(*) FROM dc24h_emails WHERE initial_owner=1") == "1"

        # Exercise the safe retry of a committed rename with a missing catalog row.
        sql("dc24h_stage4_test", "-e", "DELETE FROM dc24h_webadmin_schema_migrations WHERE version>=4")
        subprocess.run(["dc24h-stage4-init", "--config", str(BOOTSTRAP)], check=True)
        assert sql("-N", "dc24h_stage4_test", "-e", "SELECT COUNT(*) FROM dc24h_webadmin_schema_migrations") == "11"
        print("PASS legacy Stage IV table upgrade, grants and interrupted migration retry (disposable)")

        changed_admin = re.sub(
            r"(?m)^ADMIN_EMAIL=.*",
            "ADMIN_EMAIL=other-fixture@example.test",
            BOOTSTRAP.read_text(encoding="utf-8"),
        )
        INVALID.write_text(changed_admin, encoding="utf-8")
        os.chmod(INVALID, 0o600)
        change_res = subprocess.run(
            ["dc24h-stage4-init", "--config", str(INVALID)],
            text=True,
            capture_output=True,
            check=False,
        )
        if change_res.returncode == 0:
            print("Bootstrap accepted a change to an existing Owner mailbox", file=sys.stderr)
            return 1
        assert "Existing Owner requires an audited operator migration" in (change_res.stdout + change_res.stderr)
        assert sql("-N", "dc24h_stage4_test", "-e", "SELECT email FROM dc24h_emails WHERE initial_owner=1") == admin_email
        assert sql("-N", "dc24h_stage4_test", "-e", "SELECT COUNT(*) FROM dc24h_accounts WHERE role='owner'") == "1"
        assert (
            sql(
                "-N",
                "dc24h_stage4_test",
                "-e",
                "SELECT COUNT(*) FROM dc24h_account_credentials "
                "WHERE verifier LIKE '%.invalid' OR OCTET_LENGTH(verifier)<100",
            )
            == "0"
        )

        # MariaDB can write to scratch. The API requires trusted ancestors for its socket.
        api_runtime = tempfile.TemporaryDirectory(prefix="stage4-auth-fixture-", dir="/run")
        api_dir = Path(api_runtime.name)
        auth_sock = api_dir / "auth.sock"
        auth_ini_text = (STATE / "auth.ini").read_text(encoding="utf-8").replace(
            "/run/dc24h-stage4-auth/api.sock",
            str(auth_sock),
        )
        auth_ini_path = api_dir / "auth.ini"
        auth_ini_path.write_text(auth_ini_text, encoding="utf-8")
        native_log = api_dir / "native.log"
        with native_log.open("wb") as log_file:
            native_proc = subprocess.Popen(
                ["/opt/dc24h/bin/dc24h-account-admin", "--config", str(auth_ini_path), "--stage4-serving"],
                stdout=log_file,
                stderr=subprocess.STDOUT,
            )
        for _ in range(50):
            if auth_sock.is_socket():
                break
            if native_proc.poll() is not None:
                print(native_log.read_text(encoding="utf-8", errors="replace"), file=sys.stderr)
                return 1
            time.sleep(0.2)
        assert auth_sock.is_socket()

        (api_dir / "fixture.password").write_text(admin_password, encoding="utf-8")
        node_env = os.environ.copy()
        node_env["STAGE4_FIXTURE_API_DIR"] = str(api_dir)
        node_env["STAGE4_FIXTURE_PORT"] = public_port
        node_env["STAGE4_FIXTURE_ADMIN_EMAIL"] = admin_email
        subprocess.run(
            ["node", "--import", "tsx", "--test", "tests/stage4-mariadb.integration.ts"],
            cwd=repo / "webadmin",
            env=node_env,
            check=True,
        )

        backup_sql = scratch / "backup.sql"
        with backup_sql.open("wb") as dump_file:
            subprocess.run(
                [
                    "mariadb-dump",
                    "--no-defaults",
                    "-S",
                    str(socket_path),
                    "-u",
                    "root",
                    "--single-transaction",
                    "--routines",
                    "--databases",
                    "dc24h_stage4_test",
                ],
                stdout=dump_file,
                check=True,
            )
        state_backup = scratch / "state-backup"
        subprocess.run(["cp", "-a", "--", str(STATE), str(state_backup)], check=True)

        stop_process(db_proc)
        db_proc = None
        db_proc = start_database()

        assert sql("-N", "dc24h_stage4_test", "-e", "SELECT COUNT(*) FROM dc24h_emails WHERE verified_at IS NOT NULL") == "2"

        # The entire server and schema are disposable. Installers never execute this DROP.
        sql("dc24h_stage4_test", "-e", "UPDATE dc24h_webadmin_schema_migrations SET checksum=REPEAT('0',64) WHERE version=1")
        mismatch_res = subprocess.run(
            ["dc24h-stage4-init", "--config", str(BOOTSTRAP)],
            text=True,
            capture_output=True,
            check=False,
        )
        if mismatch_res.returncode == 0:
            print("Bootstrap accepted a changed migration checksum", file=sys.stderr)
            return 1
        assert "Stage IV schema failed" in (mismatch_res.stdout + mismatch_res.stderr)
        assert sql("-N", "dc24h_stage4_test", "-e", "SELECT COUNT(*) FROM dc24h_emails WHERE verified_at IS NOT NULL") == "2"
        print("PASS migration checksum mismatch refused without removing account data (disposable)")

        sql("-e", "DROP DATABASE dc24h_stage4_test")
        sql(input_bytes=backup_sql.read_bytes())
        shutil.move(str(STATE), str(scratch / "state-replaced"))
        subprocess.run(["cp", "-a", "--", str(state_backup), str(STATE)], check=True)
        assert dirs_identical(state_backup, STATE)
        assert sql("-N", "dc24h_stage4_test", "-e", "SELECT COUNT(*) FROM dc24h_emails WHERE verified_at IS NOT NULL") == "2"
        assert sql("-N", "dc24h_stage4_test", "-e", "SELECT COUNT(*) FROM dc24h_webadmin_schema_migrations") == "11"
        subprocess.run(["dc24h-stage4-init", "--config", str(BOOTSTRAP)], check=True)
        sql("dc24h_stage4_test", "-e", "DELETE FROM dc24h_sessions; DELETE FROM dc24h_challenges")
        assert (
            sql(
                "-N",
                "dc24h_stage4_test",
                "-e",
                "SELECT (SELECT COUNT(*) FROM dc24h_sessions) + (SELECT COUNT(*) FROM dc24h_challenges)",
            )
            == "0"
        )
        print("PASS MariaDB restart, matched SQL/configuration restore and session invalidation (disposable)")
        return 0
    finally:
        stop_process(native_proc)
        stop_process(db_proc)
        # Ubuntu 26.04 uses the packaged, confinement-approved runtime socket path.
        # Only the random fixture socket is removed; never touch a system socket.
        if socket_path == runtime_socket:
            socket_path.unlink(missing_ok=True)
        shutil.rmtree(scratch, ignore_errors=True)
        shutil.rmtree(STATE, ignore_errors=True)
        for path in (BOOTSTRAP, LINK, INVALID):
            path.unlink(missing_ok=True)
        if api_runtime is not None:
            api_runtime.cleanup()


if __name__ == "__main__":
    sys.exit(main())
