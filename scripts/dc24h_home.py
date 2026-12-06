"""Paths for installer-managed dc24h.eu homes and earlier installations."""

import hashlib
import re
import stat
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Optional


HOME_BASE = Path("/var/lib/dc24h.eu")
DEFAULT_HUB_NAME = "dc24h.eu"
DEFAULT_HUB_DESCRIPTION = "Direct Connect hub"
MAX_HUB_NAME_BYTES = 64
LEGACY_HUB = Path("/etc/dc24h-stage3")
LEGACY_HUB_STATE = Path("/var/lib/dc24h-stage3")
LEGACY_WEB_CONFIG = Path("/etc/dc24h")
LEGACY_WEB_AUTH = Path("/var/lib/dc24h-stage4-auth")
LEGACY_WEB_MAIL = Path("/var/lib/dc24h-stage4")


def valid_hub_name(value):
    disallowed = {"Cc", "Cf", "Cs", "Zs", "Zl", "Zp"}
    return (bool(value) and value == value.strip(" ") and value == unicodedata.normalize("NFC", value)
            and all(char == " " or unicodedata.category(char) not in disallowed for char in value)
            and len(value.encode("utf-8")) <= MAX_HUB_NAME_BYTES)


def default_hub_name(domain):
    return domain if valid_hub_name(domain) else DEFAULT_HUB_NAME


def default_hub_home(name):
    latin = unicodedata.normalize("NFKD", name.replace("Ł", "L").replace("ł", "l"))
    ascii_name = latin.encode("ascii", "ignore").decode("ascii").lower()
    directory = re.sub(r"[^a-z0-9._-]+", "-", ascii_name).strip("._-")
    if not directory:
        directory = "hub-" + hashlib.sha256(name.encode("utf-8")).hexdigest()[:12]
    return str(HOME_BASE / directory)


def supports_hub_name(source):
    return (source / "include/dc24h/configuration/hub_name.hpp").is_file()


def supports_hub_profile(source):
    return (source / "include/dc24h/configuration/hub_profile.hpp").is_file()


def supports_hub_language(source):
    return (source / "languages/us/messages.tsv").is_file()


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

    @property
    def hub_name_file(self):
        return self.hub_state / "hub-name.txt"

    @property
    def hub_profile_file(self):
        return self.hub_state / "hub-profile.ini"

    @property
    def hub_language(self):
        return self.hub / "language"

    @property
    def ssl(self):
        return self.home / "ssl" if self.home else None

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
