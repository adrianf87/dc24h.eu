#!/usr/bin/env python3
"""Offline, backup-first upgrade for a dedicated local dc24h.eu installation.

The scratch MariaDB instance must be provisioned by the operator. It must be
empty, socket-only, have events/binlog disabled, and use a different datadir.
No service is started or enabled by this module.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

from dc24h_home import DEFAULT_HUB_NAME, install_paths
from dc24h_service import MANAGED_UNITS, units_for_release


class UpgradeError(ValueError):
    pass


SYSTEM_SCHEMAS = {"mysql", "information_schema", "performance_schema", "sys"}
CODE_ROOTS = (
    "/opt/dc24h/bin", "/opt/dc24h/scripts", "/opt/dc24h/database/stage4",
    "/opt/dc24h/webadmin/dist", "/usr/local/share/dc24h/stage4",
)
NPM_ROOT = "/opt/dc24h/webadmin/node_modules"
UNITS = tuple(f"/etc/systemd/system/{unit}" for unit in MANAGED_UNITS)
SITE = "/etc/apache2/sites-available/dc24h-stage4-webadmin.conf"
SNAPSHOT = (
    "/etc/dc24h", "/etc/dc24h-stage3", "/var/lib/dc24h-stage3",
    "/var/lib/dc24h-stage4", "/var/lib/dc24h-stage4-auth",
    "/opt/dc24h", "/usr/local/share/dc24h/stage4",
    "/usr/local/sbin/dc24h-stage4-init", "/etc/sysusers.d/dc24h-stage4-webadmin.conf",
    SITE, *UNITS, "/etc/apparmor.d/local/usr.bin.msmtp",
)


def require(ok, message):
    if not ok:
        raise UpgradeError(message)


def digest(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def journal(folder, phase, **fields):
    target = folder / "upgrade.json"
    previous = json.loads(target.read_text()) if target.exists() else {}
    previous.update(phase=phase, **fields)
    fd, temporary = tempfile.mkstemp(prefix=".upgrade-", dir=folder)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            json.dump(previous, out, indent=2)
            out.write("\n")
            out.flush()
            os.fsync(out.fileno())
        os.replace(temporary, target)
        sync_directory(folder)
    finally:
        if os.path.lexists(temporary):
            os.unlink(temporary)


def recovery_journal(folder, phase, **fields):
    try:
        journal(folder, phase, **fields)
    except OSError:
        print("Cannot update recovery journal: " + phase, file=sys.stderr)


def identifier(name):
    require(isinstance(name, str) and re.fullmatch(r"[a-zA-Z0-9_]{1,64}", name),
            "Unsafe SQL identifier")
    return chr(96) + name + chr(96)


def inside(path, roots):
    p = Path(path)
    return p.is_absolute() and ".." not in p.parts and any(
        p == Path(root) or Path(root) in p.parents for root in roots)


def canonical_path(path, leaf_may_be_link=False):
    p = Path(path)
    require(p.is_absolute() and str(p) == str(path) and ".." not in p.parts,
            "Noncanonical inventory path")
    check = p.parent if leaf_may_be_link else p
    require(check.resolve(strict=True) == check, "Symlink in managed path: " + str(p))
    return p


def check_root_parents(path):
    for parent in path.parents:
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0
                and not info.st_mode & 0o022, "Untrusted managed directory: " + str(parent))


def check_publish_path(value):
    p = Path(value)
    require(p.is_absolute() and str(p) == value and ".." not in p.parts,
            "Noncanonical destination")
    for parent in p.parents:
        if not os.path.lexists(parent):
            continue
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0
                and not info.st_mode & 0o022, "Untrusted destination parent: " + str(parent))
    if os.path.lexists(p):
        canonical_path(value)


def safe_retire_candidates(old, new_paths):
    """Only paths recorded in the previous release, absent in the new manifest,
    and within dedicated immutable code roots can be retired."""
    return [entry for entry in old
            if entry["installed_path"] not in new_paths
            and not entry["is_secret"] and inside(entry["installed_path"], CODE_ROOTS)
            and entry.get("component") in {"hub", "script", "database", "webadmin"}]


def verify_managed_file(entry):
    p = canonical_path(entry["installed_path"])
    check_root_parents(p)
    info = p.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == 0,
            "Not an immutable root-owned regular file: " + str(p))
    require(re.fullmatch(r"[0-9a-f]{64}", entry.get("sha256") or "")
            and digest(p) == entry["sha256"]
            and info.st_size == entry["file_size"]
            and f"{stat.S_IMODE(info.st_mode):04o}" == entry["file_mode"],
            "Locally modified file; review before upgrade: " + str(p))
    return p


def remove_managed_units(i, indexed, target_units):
    paths = []
    for value in UNITS:
        if os.path.lexists(value):
            require(value in indexed, "Unit is missing from the installed inventory: " + value)
            paths.append(verify_managed_file(indexed[value]))
    retired = [path.name for path in paths if path.name not in target_units]
    if retired:
        i.run("systemctl", "disable", *retired)
    for path in paths:
        path.unlink()


def plan_files(old, new_paths):
    old_paths = {entry["installed_path"] for entry in old}
    require(len(old_paths) == len(old), "Duplicate paths in previous inventory")
    retired = {entry["installed_path"] for entry in safe_retire_candidates(old, new_paths)}
    retired.update((old_paths & set(UNITS)) - new_paths)
    return {
        "new": sorted(new_paths - old_paths),
        "existing": sorted(new_paths & old_paths),
        "retire": sorted(retired),
        "preserve": sorted(old_paths - new_paths - retired - {p for p in old_paths if inside(p, (NPM_ROOT,))}),
        "npm_replace": sorted(p for p in old_paths if inside(p, (NPM_ROOT,))),
    }


class Client:
    def __init__(self, socket):
        self.socket = str(socket)
        require(re.fullmatch(r"/run/(?:[a-zA-Z0-9_-]+/)+[a-zA-Z0-9_.-]+\.sock", self.socket),
                "Use an absolute local MariaDB socket under /run")
        path = canonical_path(self.socket)
        require(stat.S_ISSOCK(path.lstat().st_mode), "MariaDB socket is not a socket")

    def options(self):
        return ["--no-defaults", "--protocol=socket", "--socket=" + self.socket,
                "--user=root"]

    def sql(self, sql, database=None):
        command = ["mariadb", *self.options(), "--connect-timeout=5", "--local-infile=0",
                   "--batch", "--skip-column-names", "--raw"]
        if database:
            command += ["--database=" + database]
        # Never put SQL or credentials into the error returned to the caller.
        result = subprocess.run(command, input=sql.encode(), stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, check=False)
        require(result.returncode == 0, "MariaDB query failed")
        return result.stdout.decode("utf-8").splitlines()

    def rows(self, sql, database=None):
        return [json.loads(row) for row in self.sql(sql, database)]

    def dump(self, database, target, kind="full"):
        identifier(database)
        command = ["mariadb-dump", *self.options(), "--single-transaction",
                   "--skip-lock-tables", "--hex-blob", "--order-by-primary",
                   "--skip-comments", "--skip-dump-date"]
        if kind == "full":
            command += ["--routines", "--events", "--triggers", "--databases", database]
        elif kind == "schema":
            command += ["--no-data", "--routines", "--events", "--triggers", database]
        elif kind == "data":
            command += ["--no-create-info", "--skip-triggers", "--skip-add-locks",
                        "--skip-disable-keys", "--skip-extended-insert", "--complete-insert", database]
        elif kind == "tables":
            # A schema account can dump its tables without server-wide privileges.
            command += ["--no-tablespaces", "--skip-routines", "--skip-events", "--skip-triggers",
                        "--skip-add-locks", database]
        else:
            raise UpgradeError("Unknown dump type")
        with Path(target).open("xb") as out:
            result = subprocess.run(command, stdout=out, stderr=subprocess.DEVNULL, check=False)
            require(result.returncode == 0, "MariaDB dump failed")
            out.flush()
            os.fsync(out.fileno())
        require(Path(target).stat().st_size > 0, "Empty SQL dump")
        return digest(target)

    def restore(self, path, expected, database=None):
        require(digest(path) == expected, "SQL backup checksum mismatch")
        command = ["mariadb", *self.options(), "--connect-timeout=5", "--local-infile=0", "--binary-mode", "--batch"]
        if database:
            command += ["--database=" + database]
        with Path(path).open("rb") as stream:
            result = subprocess.run(command, stdin=stream, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, check=False)
        require(result.returncode == 0, "MariaDB restore failed")

    def info(self):
        rows = self.rows("SELECT JSON_OBJECT('datadir',@@datadir,'socket',@@socket,"
                         "'network',@@skip_networking,'events',@@event_scheduler,"
                         "'binlog',@@log_bin,'version',@@version);")
        require(len(rows) == 1 and os.path.samefile(rows[0]["socket"], self.socket),
                "MariaDB endpoint identity mismatch")
        return rows[0]

    def schemas(self):
        return set(self.sql("SELECT SCHEMA_NAME FROM information_schema.SCHEMATA;"))

    def idle(self):
        require(self.sql("SELECT COUNT(*) FROM information_schema.PROCESSLIST "
                         "WHERE ID<>CONNECTION_ID();") == ["0"],
                "MariaDB has other clients; quiesce all writers first")
        require(str(self.info()["events"]).upper() in {"OFF", "DISABLED", "0"},
                "Disable the MariaDB event scheduler during upgrade")
        require(str(self.info()["network"]) == "1" and str(self.info()["binlog"]) == "0",
                "Disable network access and binary logging for offline upgrade")
        require(not self.sql("SHOW ALL SLAVES STATUS;"), "Replication is not supported by this upgrade")
        wsrep = self.sql("SHOW VARIABLES LIKE 'wsrep_on';")
        require(not wsrep or wsrep == ["wsrep_on\tOFF"], "Galera is not supported by this upgrade")

    def drop(self, name):
        self.sql("DROP DATABASE " + identifier(name) + ";")

    def create(self, name):
        self.sql("CREATE DATABASE " + identifier(name) +
                 " CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;")

    def tables(self, name):
        return self.rows("SELECT JSON_OBJECT('name',TABLE_NAME,'type',TABLE_TYPE,"
                         "'engine',ENGINE,'next',AUTO_INCREMENT) FROM information_schema.TABLES "
                         "WHERE TABLE_SCHEMA=DATABASE() ORDER BY TABLE_NAME;", name)

    def release(self, name):
        rows = self.rows("SELECT JSON_OBJECT('id',id,'installation_id',installation_id,"
                         "'release_name',release_name,'git_commit',git_commit,"
                         "'db_schema_version',db_schema_version,"
                         "'native_migration_version',native_migration_version,"
                         "'webadmin_migration_version',webadmin_migration_version) "
                         "FROM dc24h_installed_releases WHERE is_current=TRUE;", name)
        require(len(rows) == 1, "Exactly one current installed release is required")
        return rows[0]

    def inventory(self, name):
        rows = self.rows("SELECT JSON_OBJECT('installed_path',f.installed_path,"
                         "'component',f.component,'sha256',f.sha256,'file_size',f.file_size,"
                         "'file_mode',f.file_mode,'is_secret',f.is_secret,"
                         "'source_path',f.source_path) "
                         "FROM dc24h_installed_files f JOIN dc24h_installed_releases r "
                         "ON r.id=f.release_id WHERE r.is_current=TRUE ORDER BY f.installed_path;", name)
        require(bool(rows), "Previous file inventory is missing")
        return rows

    def verify_installation(self, name, installation_id):
        require(self.sql("SELECT id FROM dc24h_installation;", name) == [installation_id],
                "Database does not belong to this installation")


def assert_scratch(prod, scratch, name, empty=False):
    source, target = prod.info(), scratch.info()
    source_path, target_path = Path(source["datadir"]).resolve(), Path(target["datadir"]).resolve()
    require(not os.path.samefile(source["datadir"], target["datadir"])
            and source_path != target_path
            and source_path not in target_path.parents and target_path not in source_path.parents
            and source["version"] == target["version"],
            "Scratch must use a distinct datadir and the same MariaDB version")
    require(str(target["network"]) == "1" and str(target["binlog"]) == "0"
            and str(target["events"]).upper() in {"OFF", "DISABLED", "0"},
            "Scratch must be socket-only, without binlog or events")
    allowed = SYSTEM_SCHEMAS if empty else SYSTEM_SCHEMAS | {name}
    require(scratch.schemas() <= allowed, "Scratch contains unexpected databases")
    scratch.idle()


def normalized_schema(path):
    # Auto-increment high-water marks are transferred separately, not discarded.
    require(Path(path).stat().st_size <= 16 * 1024 * 1024, "Schema dump is too large")
    return re.sub(rb"(?m)^(\) ENGINE=[a-zA-Z0-9_]+) AUTO_INCREMENT=[0-9]+",
                  rb"\1", Path(path).read_bytes())


def check_tables(tables):
    require(bool(tables) and all(t["type"] == "BASE TABLE" and t["engine"] == "InnoDB"
                                 for t in tables),
            "Unexpected non-InnoDB table or view; explicit migration required")
    require(len({t["name"] for t in tables}) == len(tables), "Duplicate table metadata")
    for t in tables:
        identifier(t["name"])


def rebuild_database(prod, scratch, name, folder, migrate, old_sql, old_hash):
    """Restore the old dump, migrate the clone, reconstruct a clean catalog,
    transfer all data (including ledgers) and prove logical equality."""
    assert_scratch(prod, scratch, name, empty=True)
    scratch.restore(old_sql, old_hash)
    original_data = folder / "original-data.sql"
    old_data_hash = prod.dump(name, original_data, "data")
    require(scratch.dump(name, folder / "restored-data.sql", "data") == old_data_hash,
            "Restored backup differs from the source database")
    original_tables = scratch.tables(name)
    check_tables(original_tables)
    original_counts = {t["name"]: int(scratch.sql(
        "SELECT COUNT(*) FROM " + identifier(t["name"]) + ";", name)[0]) for t in original_tables}
    migrate()
    tables = scratch.tables(name)
    check_tables(tables)
    # This profile starts from Stage IV inventory-enabled builds. Unexpected
    # table removal or row-count reduction requires an explicit reviewed transform.
    target_names = {t["name"] for t in tables}
    require(set(original_counts) <= target_names, "Migration removed an existing table")
    for table, count in original_counts.items():
        require(int(scratch.sql("SELECT COUNT(*) FROM " + identifier(table) + ";", name)[0]) >= count,
                "Migration removed existing rows: " + table)
    migrated_data = folder / "migrated-data.sql"
    migrated_hash = scratch.dump(name, migrated_data, "data")
    migrated_schema = folder / "migrated-schema.sql"
    scratch.dump(name, migrated_schema, "schema")

    assert_scratch(prod, scratch, name)
    scratch.drop(name)
    scratch.create(name)
    migrate()
    clean_tables = scratch.tables(name)
    check_tables(clean_tables)
    require([t["name"] for t in tables] == [t["name"] for t in clean_tables],
            "Clean catalog and migrated backup have different tables")
    clean_schema = folder / "clean-schema.sql"
    scratch.dump(name, clean_schema, "schema")
    require(normalized_schema(clean_schema) == normalized_schema(migrated_schema),
            "Clean catalog and migrated backup have different DDL; explicit transform required")

    scratch.sql("SET FOREIGN_KEY_CHECKS=0;\n" + "\n".join(
        "DELETE FROM " + identifier(t["name"]) + ";" for t in reversed(clean_tables))
        + "\nSET FOREIGN_KEY_CHECKS=1;", name)
    scratch.restore(migrated_data, migrated_hash, name)
    for t in tables:
        if t["next"] is not None:
            value = str(t["next"])
            require(re.fullmatch(r"[0-9]+", value), "Invalid AUTO_INCREMENT")
            scratch.sql("ALTER TABLE " + identifier(t["name"]) + " AUTO_INCREMENT=" + value + ";", name)
    require(scratch.tables(name) == tables, "Table metadata or AUTO_INCREMENT changed")
    require(scratch.dump(name, folder / "clean-data.sql", "data") == migrated_hash,
            "Clean schema data differs from the migrated backup")
    # The current catalog contains no custom views/events; equality above also
    # rejects unexpected DDL. Check all declared foreign keys after data import.
    fk_rows = scratch.rows(
        "SELECT JSON_OBJECT('table',TABLE_NAME,'constraint',CONSTRAINT_NAME,'column',COLUMN_NAME,"
        "'ref_table',REFERENCED_TABLE_NAME,'ref_column',REFERENCED_COLUMN_NAME,"
        "'ref_schema',REFERENCED_TABLE_SCHEMA) FROM information_schema.KEY_COLUMN_USAGE "
        "WHERE TABLE_SCHEMA=DATABASE() AND REFERENCED_TABLE_NAME IS NOT NULL "
        "ORDER BY TABLE_NAME,CONSTRAINT_NAME,ORDINAL_POSITION;", name)
    groups = {}
    for row in fk_rows:
        require(row["ref_schema"] == name, "Cross-schema foreign key is not supported")
        groups.setdefault((row["table"], row["constraint"], row["ref_table"]), []).append(row)
    for (table, _, ref), columns in groups.items():
        predicates = " AND ".join("p." + identifier(c["ref_column"]) + "=c." +
                                  identifier(c["column"]) for c in columns)
        nonnull = " AND ".join("c." + identifier(c["column"]) + " IS NOT NULL" for c in columns)
        require(scratch.sql("SELECT COUNT(*) FROM " + identifier(table) +
                            " c WHERE " + nonnull + " AND NOT EXISTS (SELECT 1 FROM " +
                            identifier(ref) + " p WHERE " + predicates + ");", name) == ["0"],
                "Foreign-key integrity check failed")
    prepared = folder / "prepared.sql"
    prepared_hash = scratch.dump(name, prepared)
    return prepared, prepared_hash, migrated_hash


def snapshot_paths(hub_home):
    paths = install_paths(hub_home)
    paths.check_home()
    return (*SNAPSHOT, *map(str, paths.managed_trees), *((str(paths.ssl),) if paths.ssl else ()))


def snapshot_files(folder, *, require_installation=True, hub_home=None):
    present = []
    for value in snapshot_paths(hub_home):
        p = Path(value)
        if not os.path.lexists(p):
            continue
        canonical_path(value)
        check_root_parents(p)
        require(not p.is_mount(), "Mounted installation path requires manual recovery: " + value)
        present.append(value.lstrip("/"))
    require(not require_installation or "opt/dc24h" in present and "etc/dc24h" in present,
            "Existing managed installation is incomplete")
    # Refuse nested mounts, not just mount points at the listed roots.
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        mount = line.split()[4]
        mount = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), mount)
        require(not any(inside(mount, ("/" + item,)) for item in present),
                "Nested mount in installation snapshot: " + mount)
    target = folder / "files.tar"
    command = ["tar", "--acls", "--xattrs", "--numeric-owner", "-C", "/"]
    files = ["--", *present] if present else ["--files-from=/dev/null"]
    subprocess.run([*command, "-cf", str(target), *files], check=True)
    os.chmod(target, 0o600)
    with target.open("rb") as stream:
        os.fsync(stream.fileno())
    subprocess.run([*command, "-df", str(target)], check=True)
    return target, digest(target)


def restore_files(folder, archive, expected, *, hub_home=None):
    require(digest(archive) == expected, "File backup checksum mismatch")
    # Never recursively delete a failed deployment. Quarantine each dedicated
    # tree/fixed file on its own filesystem, then restore the verified snapshot.
    quarantine = []
    for value in snapshot_paths(hub_home):
        p = Path(value)
        if not os.path.lexists(p):
            continue
        canonical_path(value)
        check_root_parents(p)
        require(not p.is_mount(), "Cannot quarantine mounted installation")
        target = Path(tempfile.mkdtemp(prefix=".dc24h-failed-", dir=p.parent)) / p.name
        os.rename(p, target)
        quarantine.append(str(target))
        recovery_journal(folder, "rollback-files", quarantine=quarantine)
    subprocess.run(["tar", "--acls", "--xattrs", "--numeric-owner", "--same-owner",
                    "--same-permissions", "-C", "/", "-xf", str(archive)], check=True)
    subprocess.run(["tar", "--acls", "--xattrs", "--numeric-owner", "-C", "/",
                    "-df", str(archive)], check=True)


def check_stopped(i):
    require(not os.path.lexists(i.APACHE_ENABLED), "Disable the Stage IV Apache site first")
    for unit in (*MANAGED_UNITS, *i.LEGACY_SERVICES):
        state = i.run("systemctl", "show", "--property=ActiveState,DropInPaths", unit,
                      capture_output=True, text=True).stdout.splitlines()
        require("ActiveState=inactive" in state and "DropInPaths=" in state,
                "Stop services and review drop-ins: " + unit)


def clean_source(i, expected):
    require(i.release_metadata()["git_commit"] == expected
            and not i.run("git", "-C", str(i.SOURCE), "status", "--porcelain",
                          "--untracked-files=normal", capture_output=True, text=True).stdout.strip(),
            "Use an unchanged, committed source checkout")



def validate_npm_tree(old, allow_legacy):
    root = Path(NPM_ROOT)
    canonical_path(str(root))
    check_root_parents(root)
    require(root.is_dir(), "npm dependency tree missing")
    previous = {entry["installed_path"]: entry for entry in old
                if inside(entry["installed_path"], (NPM_ROOT,))}
    observed = set()
    for folder, dirs, names in os.walk(root, followlinks=False):
        for name in names + [d for d in dirs if (Path(folder) / d).is_symlink()]:
            path = Path(folder) / name
            observed.add(str(path))
            if path.is_symlink():
                canonical_path(str(path), leaf_may_be_link=True)
                check_root_parents(path)
                target = os.readlink(path)
                require(not Path(target).is_absolute() and root in path.resolve(strict=True).parents,
                        "Unsafe npm symlink: " + str(path))
                info = path.lstat()
                require(info.st_uid == 0, "Unexpected npm symlink owner")
                if str(path) in previous:
                    entry = previous[str(path)]
                    require(entry["source_path"] == "generated:npm-ci-link" and
                            entry["sha256"] == hashlib.sha256(os.fsencode(target)).hexdigest() and
                            entry["file_size"] == info.st_size,
                            "Locally modified npm symlink: " + str(path))
            else:
                canonical_path(str(path))
                check_root_parents(path)
                info = path.lstat()
                require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1,
                        "Unexpected npm file: " + str(path))
                if str(path) in previous:
                    verify_managed_file(previous[str(path)])
    require(set(previous) <= observed, "Previous npm inventory contains missing files")
    if set(previous) != observed:
        # Legacy Build 5 recorded only the hidden lockfile. No other unknown
        # files may be silently replaced once complete inventory is available.
        require(allow_legacy and set(previous) == {str(root / ".package-lock.json")},
                "Incomplete npm inventory; legacy lockfile-only upgrade requires explicit acknowledgement")



def capture_grants(prod, name, record, hub_user):
    web_user = "dc24h_" + record["id"][:8] + "_production"
    accounts = {}
    for user in (web_user, web_user + "_auth", hub_user):
        require(re.fullmatch(r"[a-z][a-z0-9_]{0,63}", user), "Unsafe service SQL account")
        require(prod.sql("SELECT Host FROM mysql.user WHERE User='" + user + "';") == ["localhost"],
                "Upgrade requires existing local-only service SQL accounts")
        account = "'" + user + "'@'localhost'"
        grants = prod.sql("SHOW GRANTS FOR " + account + ";")
        require(bool(grants) and all(line.startswith("GRANT ") and
                (" ON *.* TO " in line and line.startswith("GRANT USAGE ") or
                 " ON " + identifier(name) + "." in line or
                 " ON PROCEDURE " + identifier(name) + "." in line) and
                "WITH GRANT OPTION" not in line.upper() for line in grants),
                "Unexpected external SQL grant; audited migration required")
        accounts[account] = grants
    return accounts


def restore_grants(prod, saved):
    # Only the three pre-existing, verified local service accounts are affected.
    for account, grants in saved.items():
        if sorted(prod.sql("SHOW GRANTS FOR " + account + ";")) != sorted(grants):
            prod.sql("REVOKE ALL PRIVILEGES, GRANT OPTION FROM " + account + ";")
            prod.sql("\n".join(line.rstrip(";") + ";" for line in grants))
        require(sorted(prod.sql("SHOW GRANTS FOR " + account + ";")) == sorted(grants),
                "SQL grant rollback verification failed")


def run_upgrade(i, args):
    from dataclasses import asdict
    from stage4_install import planned_manifest

    require(os.geteuid() == 0 and i.platform_id() in {"debian", "ubuntu"},
            "Upgrade requires root on Debian/Ubuntu")
    require(args.config and not args.reset_install, "Upgrade requires --config, without reset")
    os.umask(0o077)
    cfg = i.load_install_settings_from_config(
        args.config, i.run("nproc", capture_output=True, text=True).stdout.strip(), require_tls_inputs=False)
    require(not cfg["reset_existing_install"] and not cfg["reset_existing_db"],
            "Reset flags must be false in upgrade mode")
    require(cfg["db_socket"] and cfg["local_db"] and cfg["root_user"] == "root"
            and not cfg["credentials"]["root"], "Upgrade supports local root socket authentication only")
    name = cfg["database"]
    identifier(name)
    require(name not in i.RESERVED_DATABASES, "Refusing system database")
    record_bytes = i.read_owned(i.INSTALL_RECORD)
    require(record_bytes is not None, "No existing installer record")
    record = json.loads(record_bytes)
    hub_home = record["plan"].get("hub_home")
    require(cfg["hub_home"] is None or cfg["hub_home"] == hub_home,
            "Upgrade uses the hub home recorded at installation")
    paths = install_paths(hub_home)
    paths.check_home()
    plan = {"webadmin": asdict(cfg["web"]), "hub": asdict(cfg["hub"]),
            "webadmin_owner": cfg["webadmin_owner"], "hub_owner": cfg["hub_owner"],
            "database": name, "hub_user": cfg["hub_user"], "db_host": cfg["db_host"],
            "db_port": cfg["db_port"], "socket": cfg["db_socket"]}
    if hub_home:
        plan["hub_home"] = hub_home
    saved_plan = i.plan_with_added_listeners(record["plan"], plan["hub"])
    require(saved_plan == plan and re.fullmatch(r"[0-9a-f]{64}", record["id"]),
            "Upgrade cannot change installation identity or endpoint settings")
    meta = i.release_metadata()
    require(meta["git_commit"] is not None, "Upgrade requires a Git checkout")
    clean_source(i, meta["git_commit"])
    prod = Client(cfg["db_socket"])
    prod.verify_installation(name, record["id"])
    current = prod.release(name)
    require(current["installation_id"] == record["id"], "Current release identity mismatch")
    old = prod.inventory(name)
    node = Path(cfg["node_dir"]) / "bin/node"
    planned = planned_manifest(i.SOURCE, node)
    planned_paths = {e["installed_path"] for e in planned} | {str(i.HUB_UNIT)}
    target_units = units_for_release(i.SOURCE)
    changes = plan_files(old, planned_paths)
    if args.upgrade_plan:
        print(json.dumps({"mode": "plan", "database": name, "current": current,
                          "target": meta, "files": changes,
                          "note": "npm dependency tree is separately managed by npm ci"}, indent=2))
        return
    require(args.upgrade_scratch_socket, "Provide --upgrade-scratch-socket")
    require(not args.upgrade or args.confirm_upgrade, "Apply requires --confirm-upgrade")
    require(not args.upgrade or current["git_commit"] != meta["git_commit"],
            "Target Git source is already installed; no destructive reinstall")
    scratch = Client(args.upgrade_scratch_socket)
    with open("/run/dc24h-install.lock", "a", opener=lambda path, flags:
              os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)) as lock:
        lock_info = os.fstat(lock.fileno())
        require(stat.S_ISREG(lock_info.st_mode) and lock_info.st_uid == 0 and
                stat.S_IMODE(lock_info.st_mode) == 0o600 and lock_info.st_nlink == 1,
                "Unsafe installer lock")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        check_stopped(i)
        prod.idle()
        require(prod.schemas() <= SYSTEM_SCHEMAS | {name}, "Production MariaDB is not dedicated to dc24h")
        assert_scratch(prod, scratch, name, empty=True)
        require(prod.release(name) == current and prod.inventory(name) == old
                and i.read_owned(i.INSTALL_RECORD) == record_bytes, "Installation changed during preflight")
        require(not i.missing_packages(auto_install=True), "Install required OS packages before upgrade")
        require(i.run(str(node), "--version", capture_output=True, text=True).stdout.startswith("v24."),
                "Node 24 required")
        uid, gid = i.hub_identity()
        require(i.read_owned(paths.hub_state / "database.password", uid=uid, gid=gid)
                == cfg["credentials"]["hub_db"].encode(), "Hub SQL password differs from existing installation")
        i.check_install_endpoints(cfg["web"], cfg["hub"], paths)
        owners = prod.rows("SELECT JSON_OBJECT('name',CONVERT(name USING utf8mb4)) "
                           "FROM dc24h_accounts WHERE role='owner';", name)
        require(sorted(x["name"] for x in owners) ==
                sorted([cfg["webadmin_owner"], cfg["hub_owner"]]), "Both existing Owners are required")
        indexed = {e["installed_path"]: e for e in old}
        # Never overwrite an untracked or locally modified immutable file.
        for value in planned_paths:
            check_publish_path(value)
            if os.path.lexists(value):
                require(value in indexed, "Untracked destination: " + value)
                verify_managed_file(indexed[value])
        validate_npm_tree(old, args.allow_legacy_inventory)
        for entry in safe_retire_candidates(old, planned_paths):
            if os.path.lexists(entry["installed_path"]):
                verify_managed_file(entry)
        i.directory(i.BACKUP_DIR, 0o700)
        folder = Path(tempfile.mkdtemp(prefix=name + "-upgrade-", dir=i.BACKUP_DIR))
        sync_directory(i.BACKUP_DIR)
        print("Private upgrade recovery bundle: " + str(folder), flush=True)
        journal(folder, "preparing", database=name, old=current, target=meta)
        with tempfile.TemporaryDirectory(prefix="dc24h-upgrade-build-", dir="/var/tmp") as build:
            i.run("cmake", "-S", str(i.SOURCE), "-B", build,
                  "-DCMAKE_BUILD_TYPE=Release", "-DBUILD_TESTING=OFF")
            i.run("cmake", "--build", build, "--parallel", cfg["jobs"],
                  "--target", "dc24h", "dc24h-owner", "dc24h-account-admin")
            env = dict(os.environ, PATH=str(node.parent) + ":/usr/bin:/bin")
            webdir = i.SOURCE / "webadmin"
            for cmd in (["ci", "--no-audit", "--no-fund"], ["run", "typecheck"], ["run", "build:stage4-init"]):
                subprocess.run([str(node.parent / "npm"), *cmd], cwd=webdir, env=env, check=True)
            clean_source(i, meta["git_commit"])
            check_stopped(i)
            prod.idle()
            old_sql = folder / "original.sql"
            old_hash = prod.dump(name, old_sql)
            archive, archive_hash = snapshot_files(folder, hub_home=hub_home)
            grants = capture_grants(prod, name, record, cfg["hub_user"])
            grant_path = folder / "grants.json"
            with grant_path.open("x", encoding="utf-8") as out:
                json.dump(grants, out)
                out.flush()
                os.fsync(out.fileno())
            grant_hash = digest(grant_path)
            journal(folder, "backed-up", original_sha256=old_hash,
                    files_sha256=archive_hash, grants_sha256=grant_hash)

            def migrate():
                assert_scratch(prod, scratch, name)
                i.run(str(node), str(webdir / "dist/stage4-init.mjs"), "--upgrade-schema",
                      scratch.socket, name, record["id"], str(Path(build) / "dc24h"),
                      str(i.SOURCE), prod.info()["datadir"])

            prepared, prepared_hash, data_hash = rebuild_database(
                prod, scratch, name, folder, migrate, old_sql, old_hash)
            journal(folder, "qualified", prepared_sha256=prepared_hash, data_sha256=data_hash)
            if args.upgrade_prepare:
                print("Restore and clean-schema rehearsal completed; production unchanged.")
                return
            clean_source(i, meta["git_commit"])
            check_stopped(i)
            prod.idle()
            require(prod.release(name) == current and prod.inventory(name) == old
                    and i.read_owned(i.INSTALL_RECORD) == record_bytes,
                    "Installation changed after backup")
            require(prod.dump(name, folder / "before-switch-data.sql", "data") ==
                    digest(folder / "original-data.sql"), "Source data changed after backup")
            require(digest(archive) == archive_hash and digest(old_sql) == old_hash
                    and digest(prepared) == prepared_hash and digest(grant_path) == grant_hash,
                    "Recovery bundle changed")
            require(capture_grants(prod, name, record, cfg["hub_user"]) == grants,
                    "SQL grants changed after backup")
            # Leave room to restore the previous tree even with the failed
            # installation quarantined. This is intentionally conservative.
            for value in snapshot_paths(hub_home):
                p = Path(value)
                if p.exists():
                    require(shutil.disk_usage(p).free >= archive.stat().st_size + 64 * 1024 * 1024,
                            "Insufficient file recovery space")
            subprocess.run(["tar", "--acls", "--xattrs", "--numeric-owner",
                            "-C", "/", "-df", str(archive)], check=True)
            db_changed = files_changed = False
            enabled = [unit for unit in MANAGED_UNITS if i.run(
                "systemctl", "show", "--property=UnitFileState", "--value", unit,
                capture_output=True, text=True).stdout.strip() == "enabled"]

            def bootstrap():
                i.bootstrap(record, cfg["web"], name, cfg["hub_user"], cfg["root_user"],
                            cfg["db_host"], cfg["db_port"], cfg["db_socket"], cfg["webadmin_owner"],
                            cfg["admin_email"], cfg["hub_owner"], cfg["credentials"], cfg["smtp"], "")

            try:
                validate_npm_tree(old, args.allow_legacy_inventory)
                for value in planned_paths:
                    check_publish_path(value)
                    if os.path.lexists(value):
                        require(value in indexed, "Untracked destination: " + value)
                        verify_managed_file(indexed[value])
                journal(folder, "publishing-files")
                files_changed = True
                # These fixed service files may legitimately change between
                # versions. They were verified and included in the snapshot.
                remove_managed_units(i, indexed, target_units)
                if os.path.lexists(SITE):
                    verify_managed_file(indexed[SITE]).unlink()
                i.run("systemctl", "daemon-reload")
                web, hub = i.configure_certificates(cfg["web"], cfg["hub"], paths)
                manifest_path = Path(build) / "installed-files.json"
                i.run(sys.executable, str(i.SOURCE / "scripts/stage4_install.py"),
                      "--manifest-out", str(manifest_path),
                      *(("--hub-home", hub_home) if hub_home else ()), cfg["node_dir"], build,
                      web.port, web.domain, web.bind_ipv4, web.fullchain, web.private_key, umask=0o022)
                new_manifest = json.loads(manifest_path.read_text())
                new_paths = {e["installed_path"] for e in new_manifest} | {str(i.HUB_UNIT)}
                require(planned_paths <= new_paths, "Published manifest is incomplete")
                for entry in safe_retire_candidates(old, new_paths):
                    if os.path.lexists(entry["installed_path"]):
                        verify_managed_file(entry).unlink()
                clean_source(i, meta["git_commit"])
                check_stopped(i)
                prod.idle()
                prod.verify_installation(name, record["id"])
                require(prod.dump(name, folder / "last-source-data.sql", "data") ==
                        digest(folder / "original-data.sql"), "Source changed before cutover")
                journal(folder, "rebuilding-database")
                db_changed = True
                prod.drop(name)
                prod.restore(prepared, prepared_hash)
                prod.verify_installation(name, record["id"])
                require(prod.dump(name, folder / "installed-data.sql", "data") == data_hash,
                        "Restored production data differs from qualified scratch data")
                bootstrap()  # reconcile grants; do not re-enroll or rotate Owner credentials
                i.install_hub(hub, name, cfg["hub_user"], cfg["db_host"],
                              cfg["db_port"], cfg["db_socket"], replace=True, hub_home=hub_home,
                              hub_name=cfg["hub_name"] or DEFAULT_HUB_NAME)
                if record["plan"] != plan:
                    record["plan"] = plan
                    i.publish_installation_record(record, replace=True)
                summary = i.record_inventory(record, cfg["db_host"], cfg["db_port"],
                                             cfg["db_socket"], name, cfg["root_user"], "",
                                             new_manifest)
                require(summary["db_schema_version"] == meta["db_schema_version"],
                        "Installed schema label does not match target")
                journal(folder, "installed-offline", result=summary)
                print(json.dumps(summary, indent=2))
                print("Upgrade prepared offline; verify services before explicitly activating.")
            except (Exception, KeyboardInterrupt):
                recovery_journal(folder, "rollback-required")
                failed = []
                try:
                    check_stopped(i)
                except (Exception, KeyboardInterrupt):
                    recovery_journal(folder, "rollback-failed", failure="services-not-stopped")
                    raise
                if db_changed:
                    try:
                        prod.idle()
                        require(digest(old_sql) == old_hash, "Rollback SQL hash mismatch")
                        if name in prod.schemas():
                            prod.drop(name)
                        prod.restore(old_sql, old_hash)
                        prod.verify_installation(name, record["id"])
                        require(prod.dump(name, folder / "rollback-data.sql", "data") ==
                                digest(folder / "original-data.sql"), "SQL rollback verification failed")
                    except (Exception, KeyboardInterrupt):
                        failed.append("database")
                if files_changed:
                    try:
                        restore_files(folder, archive, archive_hash, hub_home=hub_home)
                        i.run("systemctl", "daemon-reload")
                        if enabled:
                            i.run("systemctl", "enable", *enabled)
                        profile = Path("/etc/apparmor.d/usr.bin.msmtp")
                        if profile.is_file() and shutil.which("apparmor_parser") and Path(
                                "/sys/kernel/security/apparmor").is_dir():
                            disabled = Path("/etc/apparmor.d/disable/usr.bin.msmtp")
                            if not os.path.lexists(disabled):
                                i.run("apparmor_parser", "-r", str(profile))
                    except (Exception, KeyboardInterrupt):
                        failed.append("files")
                if db_changed and not failed:
                    try:
                        require(digest(grant_path) == grant_hash, "Grant backup checksum mismatch")
                        restore_grants(prod, json.loads(grant_path.read_text()))
                        i.run("runuser", "-u", "dc24h-stage3", "--", "/opt/dc24h/bin/dc24h",
                              "--config", str(paths.hub / "dc24h.ini"), "--database-status")
                    except (Exception, KeyboardInterrupt):
                        failed.append("grants-or-database-status")
                recovery_journal(folder, "rollback-failed" if failed else "rolled-back-offline",
                                 failures=failed)
                if failed:
                    print("Rollback incomplete; keep services stopped and use recovery bundle.", file=sys.stderr)
                raise
