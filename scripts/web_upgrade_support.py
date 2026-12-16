"""Bridge from the browser deployment controller to native release and database code."""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from dc24h_upgrade import UpgradeError
from installer_support import installer_call


def native(operation, *args, timeout=10):
    try:
        return installer_call(operation, *args, timeout=timeout)
    except ValueError as error:
        raise UpgradeError(str(error)) from None


@dataclass(frozen=True)
class UpgradeRelease:
    source: Path
    version: str
    from_versions: tuple
    hub_migration: int
    webadmin_migration: int

    def accepts(self, current):
        native("require-upgrade-path", {
            "from": self.from_versions, "hub_migration": self.hub_migration,
            "webadmin_migration": self.webadmin_migration,
        }, current)


def release_for(_installer, source):
    manifest = native("read-upgrade-manifest", str(source))
    return UpgradeRelease(source, manifest["version"], tuple(manifest["from"]),
                          manifest["hub_migration"], manifest["webadmin_migration"])


def approved_checkout(value):
    return Path(native("approved-checkout", str(value)))


@dataclass(frozen=True)
class DatabaseSettings:
    name: str
    host: str
    port: str
    user: str
    password: str = field(repr=False)
    socket: Optional[str] = None


class SchemaDatabase:
    def __init__(self, _installer, settings, private_directory, filename):
        self.connection = {"config": str(private_directory / filename), "name": settings.name,
                           "socket": settings.socket or "", "host": settings.host, "port": settings.port}
        self.call("configure", settings.user, settings.password)

    def call(self, operation, *args):
        return native("web-database", operation, self.connection, *args, timeout=None)

    def installed_release(self, installation_id):
        return self.call("installed-release", installation_id)

    def inventory(self, release):
        return self.call("inventory", release)

    def require_empty(self):
        self.call("require-empty")

    def restore_tables(self, target, checksum):
        self.call("restore", str(target), checksum)

    def remove_new_objects(self, old_tables, old_procedures):
        self.call("remove-new-objects", list(old_tables), list(old_procedures))


def shipped_procedures(directory, migration_rows):
    return native("shipped-procedures", str(directory), migration_rows)


def backup_database(database, folder, migration_directory=Path("/opt/dc24h/database/stage4")):
    target, checksum, tables, procedures = database.call("backup", str(folder), str(migration_directory))
    return Path(target), checksum, tables, procedures
