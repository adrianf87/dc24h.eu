"""Bridge from the installer orchestration to native helpers."""
import json
import os
from pathlib import Path
import subprocess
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


class CertificateError(ValueError):
    pass


@lru_cache(maxsize=1)
def support_binary():
    global _support_build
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


def installer_call(operation, *args, timeout=10):
    result = subprocess.run([str(support_binary()), operation], input=json.dumps(args), capture_output=True, encoding="utf-8",
                            text=True, check=False, timeout=timeout)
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


def planned_manifest(source, node):
    return installer_call("planned-manifest", str(source), str(node))
