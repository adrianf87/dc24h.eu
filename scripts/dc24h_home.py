"""Paths for installer-managed dc24h.eu homes and earlier installations."""

import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Optional


HOME_BASE = Path("/var/lib/dc24h.eu")
LEGACY_HUB = Path("/etc/dc24h-stage3")
LEGACY_HUB_STATE = Path("/var/lib/dc24h-stage3")
LEGACY_WEB_CONFIG = Path("/etc/dc24h")
LEGACY_WEB_AUTH = Path("/var/lib/dc24h-stage4-auth")
LEGACY_WEB_MAIL = Path("/var/lib/dc24h-stage4")


def valid_hub_home(value):
    if not re.fullmatch(r"(?:/[A-Za-z0-9._-]{1,255}){2,}", value) or len(value) > 448:
        return False
    path = Path(value)
    if str(path) != value or ".." in path.parts:
        return False
    reserved = (
        LEGACY_HUB_STATE, LEGACY_WEB_AUTH, LEGACY_WEB_MAIL, Path("/opt/dc24h"),
        Path("/opt/dc24h-stage3"), Path("/var/backups"), Path("/var/tmp"),
        *(Path("/") / name for name in ("etc", "usr", "dev", "proc", "sys", "run", "root", "tmp")),
    )
    return all(not path.is_relative_to(item) and not item.is_relative_to(path) for item in reserved)


@dataclass(frozen=True)
class InstallPaths:
    home: Optional[Path]
    hub: Path
    hub_state: Path
    web_config: Path
    web_auth: Path
    web_mail: Path

    @property
    def managed_trees(self):
        return (self.hub, self.home / "webadmin") if self.home else ()

    def check_home(self, *, create=False):
        if self.home is None:
            return
        # Parents must be controlled by root. Both service accounts need to
        # traverse them, while the component directories protect their own data.
        for path in (*reversed(self.home.parents), self.home):
            try:
                info = path.lstat()
            except FileNotFoundError:
                if not create:
                    continue
                path.mkdir()
                path.chmod(0o755)
                info = path.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
                    or info.st_mode & 0o022 or not info.st_mode & 0o001):
                raise ValueError(f"Hub home requires root-owned, searchable directories: {path}")


def install_paths(value=None):
    if value is None:
        return InstallPaths(None, LEGACY_HUB, LEGACY_HUB_STATE,
                            LEGACY_WEB_CONFIG, LEGACY_WEB_AUTH, LEGACY_WEB_MAIL)
    if not isinstance(value, str) or not valid_hub_home(value):
        raise ValueError("Invalid HUB_HOME: use an absolute path for a dedicated hub directory")
    home = Path(value)
    hub, webadmin = home / "hub", home / "webadmin"
    return InstallPaths(home, hub, hub / "state", webadmin / "private", webadmin / "auth", webadmin / "mail")
