"""Release selection and database backups for the browser installer."""

import argparse
import json
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from dc24h_upgrade import Client, digest, identifier, require


VERSION = re.compile(r"[0-9][0-9A-Za-z.+-]{1,63}")
ROUTINES = {"stage4_confirm_registration", "stage4_confirm_owner"}
ROUTINE_DDL = re.compile(r"CREATE (?:OR REPLACE )?PROCEDURE (?:IF NOT EXISTS )?([a-z0-9_]+)\(")
MANAGED_SQL = Path("/opt/dc24h/database/stage4")


def migration_levels(source):
    native = json.loads((source / "database/migrations/manifest.json").read_text(encoding="utf-8"))["migrations"]
    stage4 = sorted((source / "database/stage4").glob("*.sql"))
    require([entry["version"] for entry in native] == list(range(1, len(native) + 1)) and native,
            "Invalid native migration catalog")
    require([p.name.split("_", 1)[0] for p in stage4] == [f"{i:04d}" for i in range(1, len(stage4) + 1)] and stage4,
            "Invalid WebAdmin migration catalog")
    return {"hub_migration": len(native), "webadmin_migration": len(stage4)}


@dataclass(frozen=True)
class UpgradeRelease:
    source: Path
    version: str
    from_versions: tuple
    hub_migration: int
    webadmin_migration: int

    def accepts(self, current):
        require(current["version"] in self.from_versions and
                current["native"] <= self.hub_migration and current["webadmin"] <= self.webadmin_migration,
                "The selected release has no upgrade path from the installed version")


def release_for(installer, source):
    version = installer.release_metadata(source)["hub_version"]
    require(VERSION.fullmatch(version), "Invalid release version")
    path = source / "config/upgrades" / (version + ".json")
    require(path.is_file(), f"Missing upgrade manifest for {version}")
    manifest = json.loads(path.read_text(encoding="utf-8"))
    levels = migration_levels(source)
    previous = manifest.get("from")
    require(manifest.get("version") == version and manifest.get("files") == "stage4-install-inventory" and
            all(manifest.get(key) == level for key, level in levels.items()) and
            isinstance(previous, list) and previous and
            all(isinstance(item, str) and VERSION.fullmatch(item) for item in previous) and
            len(set(previous)) == len(previous), "Upgrade manifest does not match the shipped release")
    return UpgradeRelease(source, version, tuple(previous), **levels)


def approved_checkout(value):
    source = Path(value).resolve(strict=True)
    for path in (source, *source.parents):
        meta = path.stat()
        require(stat.S_ISDIR(meta.st_mode) and meta.st_uid == 0 and not meta.st_mode & 0o022,
                "Additional release checkouts require root-owned directories")
    # Versions selected in the form come from the operator's approved checkouts.
    # The browser never supplies a filesystem path or a Git reference.
    return source


@dataclass(frozen=True)
class DatabaseSettings:
    name: str
    host: str
    port: str
    user: str
    password: str = field(repr=False)
    socket: Optional[str] = None


class SchemaDatabase(Client):
    """Run MariaDB clients with a private option file and an existing database account."""

    def __init__(self, installer, settings, private_directory, filename):
        self.settings = settings
        self.config = private_directory / filename
        options = {"user": settings.user, "password": settings.password}
        body = "[client]\n" + "".join(f"{key}={installer._quote_ini_value(value)}\n" for key, value in options.items())
        with open(self.config, "x", encoding="utf-8", opener=lambda path, flags: os.open(path, flags, 0o600)) as stream:
            stream.write(body)

    def options(self):
        settings = self.settings
        location = (["--protocol=socket", "--socket=" + settings.socket] if settings.socket else
                    ["--protocol=tcp", "--host=" + settings.host, "--port=" + settings.port])
        return ["--defaults-file=" + str(self.config), *location]

    def query(self, statement):
        return self.sql(statement, self.settings.name)

    def objects(self):
        tables = self.query(
            "SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() ORDER BY TABLE_NAME;")
        for table in tables:
            identifier(table)
        return set(tables)

    def procedures(self):
        return set(self.query("SELECT ROUTINE_NAME FROM information_schema.ROUTINES "
                              "WHERE ROUTINE_SCHEMA=DATABASE();"))

    def require_empty(self):
        require(not self.objects() and not self.procedures() and not self.query(
            "SELECT EVENT_NAME FROM information_schema.EVENTS WHERE EVENT_SCHEMA=DATABASE();"),
            "The destination database must already exist and be empty")

    def installed_release(self, installation_id):
        records = self.rows(
            "SELECT JSON_OBJECT('id',installation_id,'version',hub_version,'native',native_migration_version,"
            "'webadmin',webadmin_migration_version,'release_id',id) "
            "FROM dc24h_installed_releases WHERE is_current=1 LIMIT 2;",
            self.settings.name,
        )
        require(len(records) == 1 and records[0]["id"] == installation_id and self.query(
            "SELECT id FROM dc24h_installation;") == [installation_id],
            "The old database does not belong to this dc24h installation")
        return records[0]

    def inventory(self, release):
        return self.rows(
            "SELECT JSON_OBJECT('installed_path',installed_path,'component',component,'is_secret',is_secret,"
            "'source_path',source_path,"
            "'sha256',sha256,'file_mode',file_mode,'file_size',file_size) "
            f"FROM dc24h_installed_files WHERE release_id={int(release['release_id'])};",
            self.settings.name,
        )

    def check_application_schema(self):
        require(not self.query("SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() "
                               "AND (TABLE_TYPE<>'BASE TABLE' OR ENGINE<>'InnoDB');") and
                not self.query("SELECT TRIGGER_NAME FROM information_schema.TRIGGERS "
                               "WHERE TRIGGER_SCHEMA=DATABASE();") and
                not self.query("SELECT EVENT_NAME FROM information_schema.EVENTS WHERE EVENT_SCHEMA=DATABASE();") and
                not self.procedures() - ROUTINES,
                "Browser upgrades support the dc24h InnoDB schema and its shipped procedures")

    def restore_tables(self, target, checksum):
        self.restore(target, checksum, self.settings.name)

    def rebuild_tables(self, backup, checksum):
        """Recreate this installation's tables from a verified backup before migrations."""
        require(digest(backup) == checksum, "SQL backup checksum mismatch")
        self.remove_new_objects(set(), set())
        self.require_empty()
        self.restore_tables(backup, checksum)

    def remove_new_objects(self, old_tables, old_procedures):
        self.check_application_schema()
        tables = self.objects() - old_tables
        procedures = self.procedures() - old_procedures
        if tables or procedures:
            statements = ["SET FOREIGN_KEY_CHECKS=0;"]
            statements.extend(f"DROP TABLE {identifier(name)};" for name in sorted(tables))
            statements.extend(f"DROP PROCEDURE {identifier(name)};" for name in sorted(procedures))
            statements.append("SET FOREIGN_KEY_CHECKS=1;")
            self.query("\n".join(statements))


def shipped_procedures(directory, migration_rows):
    """Recover procedure definitions from the checksummed source ledger."""
    definitions = {}
    files = sorted(directory.glob("*.sql"))
    for index, row in enumerate(migration_rows, 1):
        require(index <= len(files) and row == [str(index), digest(files[index - 1])],
                "The installed WebAdmin migration does not match the database ledger")
        for statement in files[index - 1].read_text(encoding="utf-8").split("\n@@\n"):
            statement = statement.strip()
            match = ROUTINE_DDL.match(statement)
            if match:
                require(match[1] in ROUTINES, "Unknown WebAdmin database procedure")
                definitions[match[1]] = statement
    require(definitions.keys() == ROUTINES, "The installed WebAdmin procedures are incomplete")
    require(all("//" not in ddl for ddl in definitions.values()), "Unsupported procedure delimiter")
    return "DELIMITER //\n" + "\n".join(ddl.rstrip(";") + "//" for ddl in definitions.values()) + "\nDELIMITER ;\n"


def backup_database(database, folder, migration_directory=MANAGED_SQL):
    database.check_application_schema()
    old_tables = database.objects()
    old_procedures = database.procedures()
    rows = [line.split("\t") for line in database.query(
        "SELECT version,checksum FROM dc24h_webadmin_schema_migrations ORDER BY version;")]
    procedures = shipped_procedures(migration_directory, rows)
    target = folder / "database.sql"
    database.dump(database.settings.name, target, "tables")
    # Restore into a supplied database without depending on the old account's
    # DEFINER or granting the destination account server administrator rights.
    with target.open("ab") as stream:
        stream.write(("\n" + procedures).encode("utf-8"))
        stream.flush()
        os.fsync(stream.fileno())
    return target, digest(target), old_tables, old_procedures


def write_manifest(installer, source, previous):
    current = installer.release_metadata(source)["hub_version"]
    require(all(VERSION.fullmatch(version) for version in [current, *previous]), "Invalid release version")
    directory = source / "config/upgrades"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / (current + ".json")
    descriptor = {"version": current, "from": list(dict.fromkeys(previous)),
                  **migration_levels(source), "files": "stage4-install-inventory"}
    with path.open("x", encoding="utf-8") as stream:
        json.dump(descriptor, stream, indent=2)
        stream.write("\n")
    return path


if __name__ == "__main__":
    import install_dc24h

    parser = argparse.ArgumentParser(description="Generate an upgrade manifest for the current source release.")
    parser.add_argument("--from-version", action="append", required=True)
    options = parser.parse_args()
    print(write_manifest(install_dc24h, install_dc24h.SOURCE, options.from_version))
