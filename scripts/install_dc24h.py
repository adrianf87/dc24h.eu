#!/usr/bin/python3
"""Install or upgrade dc24h.eu and WebAdmin on Debian or Ubuntu."""

import argparse
import fcntl
import getpass
import grp
import hashlib
import hmac
import ipaddress
import json
import os
import pwd
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import warnings
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from stage4_install import (
    CERTIFICATE_FILES, CERTIFICATE_TARGETS, CertificateError, CertificateStore, DEFAULT_HUB_DESCRIPTION,
    DEFAULT_HUB_NAME, MANAGED_UNITS, SPLIT_UNITS, UNIT, default_hub_home, default_hub_name,
    install_paths, programs_for_release, release_features, units_for_release, valid_hub_home, valid_hub_name,
)


SOURCE = Path(__file__).resolve().parents[1]
COMMAND_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"}
CONFIG = Path("/etc/dc24h")
BACKUP_DIR = Path("/var/backups/dc24h")
INSTALL_RECORD = CONFIG / "installer.json"
SYSTEMD_DIR = Path("/etc/systemd/system")
HUB_UNIT = SYSTEMD_DIR / UNIT
APACHE_SITE = Path("/etc/apache2/sites-available/dc24h-stage4-webadmin.conf")
APACHE_ENABLED = Path("/etc/apache2/sites-enabled/dc24h-stage4-webadmin.conf")
LEGACY_SERVICES = (
    "dc24h.service", "dc24h-twilight.service",
    *(unit.replace("dc24h-", "dc24h-twilight-", 1) for unit in SPLIT_UNITS),
)
PACKAGE_GROUPS = {
    "Apache2": ("apache2",),
    "MariaDB": ("mariadb-server", "mariadb-client"),
    "Build and runtime dependencies": (
        "build-essential", "cmake", "libssl-dev", "libgcrypt20-dev", "libutf8proc-dev",
        "libmariadb-dev", "libcurl4-openssl-dev", "nlohmann-json3-dev", "libmaxminddb-dev", "python3-maxminddb",
        "msmtp", "ca-certificates", "openssl", "iproute2",
    ),
}
ACCOUNT_LOGIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
ADC_CID = re.compile(r"[A-Z2-7]{38}[AIQY]")
SQL_IDENTIFIER = re.compile(r"[a-z][a-z0-9_]{0,26}")
RESERVED_DATABASES = {"mysql", "sys", "information_schema", "performance_schema", "dc24h_stage4_test"}
RESERVED_USERS = {"root", "mysql", "mariadb", "admin"}
MAILBOX = re.compile(r"[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", re.IGNORECASE | re.ASCII)
PLACEHOLDER_PASSWORD = re.compile(
    r"(?:password|administrator|admin|root|changeme|replace|secret|example|placeholder|1234|qwerty|test)[0-9!@#$._-]*",
    re.IGNORECASE,
)


class InstallationError(Exception):
    pass


@dataclass(frozen=True)
class Endpoint:
    domain: str
    public_ipv4: str
    bind_ipv4: str
    port: str
    fullchain: str
    private_key: str


@dataclass(frozen=True)
class HubEndpoint(Endpoint):
    adc_port: str
    bind_ipv6: Optional[str] = None

    def bind_addresses(self):
        if self.bind_ipv6 is None:
            return (self.bind_ipv4,)
        return (self.bind_ipv4, self.bind_ipv6)

    def listener_ports(self):
        listeners = [("ADCS", self.port)]
        if self.adc_port != "none":
            listeners.append(("ADC", self.adc_port))
        return listeners


def run(*args, **options):
    return subprocess.run(args, env=COMMAND_ENV, check=True, **options)


def ask(label, valid, default=None):
    suffix = f" [{default}]" if default is not None else ""
    while True:
        value = input(f"{label}{suffix}: ").strip()
        if not value and default is not None:
            value = default
        if valid(value):
            return value
        print("Invalid value. Try again.")


def confirm(label, default=False):
    return ask(label, lambda value: value.lower() in {"y", "n"}, "Y" if default else "N").lower() == "y"


CONFIG_KEYS = {
    "NODE_DIR", "BUILD_JOBS", "INSTALL_MISSING_PACKAGES", "RESET_EXISTING_INSTALL",
    "WEBADMIN_DOMAIN", "WEBADMIN_PUBLIC_IPV4", "WEBADMIN_BIND_IPV4", "WEBADMIN_PORT",
    "WEBADMIN_TLS_FULLCHAIN", "WEBADMIN_TLS_PRIVATE_KEY",
    "HUB_REUSE_WEBADMIN", "HUB_DOMAIN", "HUB_PUBLIC_IPV4", "HUB_BIND_IPV4", "HUB_PORT", "HUB_ADC_PORT",
    "HUB_BIND_IPV6", "HUB_TLS_FULLCHAIN", "HUB_TLS_PRIVATE_KEY", "HUB_HOME", "HUB_NAME",
    "MARIADB_HOST", "MARIADB_PORT", "MARIADB_SOCKET", "MARIADB_DATABASE",
    "MARIADB_RESET_EXISTING", "MARIADB_IMPORT_EXISTING_USERS",
    "MARIADB_HUB_USER", "MARIADB_HUB_PASSWORD", "MARIADB_ROOT_USER", "MARIADB_ROOT_PASSWORD",
    "WEBADMIN_OWNER_LOGIN", "WEBADMIN_OWNER_EMAIL", "WEBADMIN_OWNER_PASSWORD",
    "HUB_OWNER_LOGIN", "HUB_OWNER_CID", "HUB_OWNER_PASSWORD",
    "SMTP_HOST", "SMTP_PORT", "SMTP_SSL", "SMTP_STARTTLS", "SMTP_USERNAME", "SMTP_PASSWORD",
    "CREDENTIALS_OUTPUT_FILE",
}


def validate_password_value(value, minimum=0):
    printable = len(value.encode("utf-8")) <= 1024 and all(ord(ch) >= 32 and ord(ch) != 127 for ch in value)
    if not printable:
        return False
    if minimum and (
        len(value) < minimum or value != value.strip() or len(set(value)) < 8
        or PLACEHOLDER_PASSWORD.fullmatch(value)
    ):
        return False
    return True


def password(label, minimum=0, repeat=False):
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        while True:
            value = getpass.getpass(label + ": ")
            if not validate_password_value(value, minimum):
                print(f"Use a single-line password with at least {minimum} characters. "
                      "New passwords need eight distinct characters and no surrounding whitespace.")
                continue
            if not repeat or getpass.getpass("Confirm password: ") == value:
                return value
            print("Passwords differ. Try again.")


def missing_packages(auto_install=None):
    approved = []
    declined = []
    for group, packages in PACKAGE_GROUPS.items():
        missing = []
        for package in packages:
            status = subprocess.run(
                ["dpkg-query", "-W", "-f=${db:Status-Status}", package],
                env=COMMAND_ENV, capture_output=True, text=True,
            )
            if status.returncode or status.stdout != "installed":
                missing.append(package)
        if not missing:
            print(f"Required packages for {group} are installed.")
            continue
        print(f"Missing packages for {group} ({', '.join(missing)})")
        if auto_install is None:
            decision = confirm("Install these packages")
        else:
            decision = bool(auto_install)
        (approved if decision else declined).extend(missing)
    if declined:
        raise InstallationError("Required packages were declined: " + ", ".join(declined))
    return approved


def dns_name(value):
    labels = value.lower().split(".")
    return (len(value) <= 253 and len(labels) >= 2 and re.match(r"[a-z]", labels[-1])
            and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels))


def ipv4(value):
    try:
        address = ipaddress.IPv4Address(value)
        return not (address.is_unspecified or address.is_multicast or address.is_reserved)
    except ipaddress.AddressValueError:
        return False


def assigned_ipv4_addresses():
    interfaces = json.loads(run("ip", "-j", "-4", "address", "show", capture_output=True).stdout)
    return [item["local"] for interface in interfaces for item in interface.get("addr_info", []) if "local" in item]


def assigned_ipv6_addresses(*filters):
    interfaces = json.loads(run("ip", "-j", "-6", "address", "show", *filters, capture_output=True).stdout)
    return [str(ipaddress.IPv6Address(item["local"])) for interface in interfaces
            for item in interface.get("addr_info", []) if "local" in item]


def route_source_address(ip_version, destination):
    route = subprocess.run(
        ["ip", "-j", ip_version, "route", "get", destination],
        env=COMMAND_ENV, capture_output=True, text=True,
    )
    if route.returncode == 0:
        try:
            entries = json.loads(route.stdout)
            return entries[0].get("prefsrc") if entries else None
        except (ValueError, KeyError, IndexError):
            pass
    return None


def detect_wan_ipv4(preferred_public_ipv4=None):
    """Detect the server's non-loopback IPv4 for the WebAdmin and hub listeners."""
    assigned = assigned_ipv4_addresses()
    if preferred_public_ipv4 and preferred_public_ipv4 in assigned:
        addr = ipaddress.IPv4Address(preferred_public_ipv4)
        if not addr.is_loopback:
            return preferred_public_ipv4
    route_source = route_source_address("-4", "1.1.1.1")
    if route_source in assigned and not ipaddress.IPv4Address(route_source).is_loopback:
        return route_source
    for candidate in assigned:
        addr = ipaddress.IPv4Address(candidate)
        if not (addr.is_loopback or addr.is_link_local or addr.is_unspecified or addr.is_multicast):
            return candidate
    raise InstallationError("Cannot detect a non-loopback WAN IPv4 address on local interfaces.")


def resolve_bind_ipv4(value, public_ipv4, key):
    raw = (value or "").strip()
    if raw.lower() in {"", "auto", "wan", "0.0.0.0"}:
        return detect_wan_ipv4(public_ipv4)
    if not ipv4(raw):
        raise InstallationError(f"Invalid configuration value for {key}")
    return raw


def detect_wan_ipv6():
    """Select a stable IPv6 address from an up interface, if one is assigned."""
    assigned = assigned_ipv6_addresses("scope", "global", "up", "-tentative", "-dadfailed", "-deprecated", "-temporary")
    if not assigned:
        return None
    route_source = route_source_address("-6", "2606:4700:4700::1111")
    if route_source in assigned:
        return route_source
    return next((address for address in assigned if ipaddress.IPv6Address(address).is_global), assigned[0])


def ipv6_bind_address(value):
    # The hub accepts numeric addresses without an interface scope.
    if "%" in value:
        return None
    try:
        address = ipaddress.IPv6Address(value)
    except ipaddress.AddressValueError:
        return None
    if address.is_link_local or address.is_multicast or address.ipv4_mapped is not None:
        return None
    return str(address)


def resolve_bind_ipv6(value):
    raw = value.strip().lower()
    if raw in {"", "auto", "wan"}:
        return detect_wan_ipv6()
    if raw == "none":
        return None
    address = ipv6_bind_address(raw)
    if address is None:
        raise InstallationError("Invalid configuration value for HUB_BIND_IPV6")
    return address


def port(value):
    return bool(re.fullmatch(r"[1-9][0-9]{0,4}", value)) and int(value) <= 65535


def listener_port(value):
    return port(value) and value not in {"3306", "4278"}


def valid_adc_port(value):
    return value.lower() == "none" or listener_port(value)


def default_adc_port(web_port, adcs_port):
    return next(candidate for candidate in ("1511", "1512", "1513") if candidate not in {web_port, adcs_port})


def tls_path_syntax(value):
    return bool(re.fullmatch(r"/[a-zA-Z0-9._/-]+", value))


def tls_path(value):
    return tls_path_syntax(value) and Path(value).is_file()


def endpoint(label, default_port, shared=None):
    print(f"Enter the {label} endpoint (WAN). Use 'auto' or '0.0.0.0' to bind automatically to the server's WAN IPv4.")
    if shared:
        domain, public_ipv4 = shared.domain, shared.public_ipv4
    else:
        domain = ask(f"{label} DNS domain", dns_name).lower()
        try:
            detected_wan = detect_wan_ipv4()
        except InstallationError:
            detected_wan = None
        public_ipv4 = ask(f"{label} public IPv4", ipv4, detected_wan)
    try:
        default_bind = shared.bind_ipv4 if shared else detect_wan_ipv4(public_ipv4)
    except InstallationError:
        default_bind = public_ipv4
    bind_raw = ask(
        f"{label} WAN bind IPv4 (or 'auto'/'0.0.0.0' for server WAN IP)",
        lambda value: value.lower() in {"auto", "wan", "0.0.0.0"} or ipv4(value),
        default_bind,
    )
    bind_ipv4 = resolve_bind_ipv4(bind_raw, public_ipv4, f"{label} bind IPv4")
    tcp_port = ask(f"{label} TCP port (1-65535, except 3306 and 4278)", listener_port, default_port)
    if shared and confirm(f"Use the WebAdmin TLS certificate for the {label}", default=True):
        fullchain, private_key = shared.fullchain, shared.private_key
    else:
        certificate_dir = "/etc/letsencrypt/live/" + domain
        fullchain = ask(f"{label} TLS full chain (absolute path)", tls_path, certificate_dir + "/fullchain.pem")
        private_key = ask(f"{label} TLS private key (absolute path)", tls_path, certificate_dir + "/privkey.pem")
    return Endpoint(domain, public_ipv4, bind_ipv4, tcp_port, fullchain, private_key)


def validate_listener_conflicts(web, hub):
    if hub.adc_port == hub.port:
        raise InstallationError("Select distinct TCP ports for ADC and ADCS.")
    shared_ipv4 = {web.public_ipv4, web.bind_ipv4} & {hub.public_ipv4, hub.bind_ipv4}
    for protocol, tcp_port in hub.listener_ports():
        if web.port == tcp_port and (web.port == "443" or shared_ipv4):
            raise InstallationError(f"Select distinct HTTPS and {protocol} listener addresses or ports.")


def listener_address(address, tcp_port):
    if ":" in address:
        return f"[{address}]:{tcp_port}"
    return f"{address}:{tcp_port}"


def verify_tcp_listener(protocol, address, tcp_port):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as probe:
            # Match the serving hub so closing TCP connections do not block a rebind.
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if family == socket.AF_INET6:
                probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            probe.bind((address, int(tcp_port)))
            probe.listen(1)
    except OSError as error:
        raise InstallationError(
            f"{protocol} listener {listener_address(address, tcp_port)} is unavailable "
            f"[errno {error.errno}]: {error.strerror}"
        ) from error


def verify_endpoints(web, hub, *, custom_certificates=()):
    validate_listener_conflicts(web, hub)
    assigned = set(assigned_ipv4_addresses())
    if hub.bind_ipv6 not in {None, "::"}:
        assigned.update(assigned_ipv6_addresses())
    web_listeners = [] if web.port == "443" else [("WebAdmin", web.port)]
    for name, selected, addresses, listeners in (
            ("WebAdmin", web, (web.bind_ipv4,), web_listeners),
            ("Hub", hub, hub.bind_addresses(), hub.listener_ports())):
        for address in addresses:
            if address != "::" and address not in assigned:
                raise InstallationError(f"{name} bind address {address} is absent from local interfaces.")
            for protocol, tcp_port in listeners:
                verify_tcp_listener(protocol, address, tcp_port)
        try:
            options = {"stdout": subprocess.PIPE, "stderr": subprocess.DEVNULL}
            san = run("openssl", "x509", "-in", selected.fullchain, "-noout", "-ext", "subjectAltName", **options)
            trust = ["-partial_chain", "-trusted", selected.fullchain] if name in custom_certificates else []
            run("openssl", "verify", "-purpose", "sslserver", "-verify_hostname", selected.domain,
                *trust, "-untrusted", selected.fullchain, selected.fullchain, **options)
            certificate = run("openssl", "x509", "-in", selected.fullchain, "-noout", "-pubkey", **options)
            key = run("openssl", "pkey", "-in", selected.private_key, "-passin", "pass:", "-pubout", **options)
        except subprocess.CalledProcessError:
            raise InstallationError(f"{name} requires a trusted certificate for {selected.domain} and a readable key.") from None
        if b"DNS:" not in san.stdout or certificate.stdout != key.stdout:
            raise InstallationError(f"{name} TLS files must contain a DNS SAN and a matching private key.")


def certificate_store(paths, source=None):
    source = SOURCE if source is None else source
    if paths.ssl and release_features(source)["certificates"]:
        return CertificateStore(paths.ssl)
    return None


def current_certificate(paths, target, domain):
    store = certificate_store(paths)
    if store and os.path.lexists(store.settings) and store.domains()[target] == domain:
        selected = store.selection(target, domain)
        return (*map(str, (store.current(target) / name for name in CERTIFICATE_FILES)),
                selected["mode"] == "letsencrypt")
    return None


def check_install_endpoints(web, hub, paths):
    selected_web = current_certificate(paths, "webadmin", web.domain)
    selected_hub = current_certificate(paths, "hub", hub.domain)
    custom = [name for name, selected in (("WebAdmin", selected_web), ("Hub", selected_hub))
              if selected and not selected[2]]
    verify_endpoints(
        replace(web, fullchain=selected_web[0], private_key=selected_web[1]) if selected_web else web,
        replace(hub, fullchain=selected_hub[0], private_key=selected_hub[1]) if selected_hub else hub,
        custom_certificates=custom,
    )


def configure_certificates(web, hub, paths, *, source=None, replace_targets=(), modes=None):
    store = certificate_store(paths, source)
    if not store:
        return web, hub
    # Existing optional coordinated-renewal deployments manage their own paths.
    renewal = Path("/etc/dc24h-tls/served/current")
    if not os.path.lexists(store.settings) and any(
        Path(endpoint.fullchain).parent == renewal for endpoint in (hub, web)
    ):
        return web, hub
    paths.check_home(create=True)
    configured = {}
    try:
        previous = store.domains() if os.path.lexists(store.settings) else {}
        domains = {"hub": hub.domain, "webadmin": web.domain if web.fullchain else None}
        for target, endpoint in zip(CERTIFICATE_TARGETS, (hub, web)):
            domain = domains[target]
            if domain is None:
                configured[target] = endpoint
                continue
            if previous.get(target) == domain and target not in replace_targets:
                store.selection(target, domain)
            else:
                store.import_files(target, domain, endpoint.fullchain, endpoint.private_key, (modes or {}).get(target))
            chain, key = (str(store.current(target) / name) for name in CERTIFICATE_FILES)
            configured[target] = replace(endpoint, fullchain=chain, private_key=key)
        if previous != domains:
            store.save_domains(domains)
    except (OSError, CertificateError) as error:
        raise InstallationError(f"Cannot configure installed TLS certificates: {error}") from None
    return configured["webadmin"], configured["hub"]


def read_owned(path, mode=0o600, uid=0, gid=0):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != uid
                or info.st_gid != gid or stat.S_IMODE(info.st_mode) != mode or info.st_size > 65536):
            raise InstallationError(f"Unexpected ownership or permissions on {path}")
        return stream.read(65536)


def publish(path, data, mode=0o600, uid=0, gid=0, *, replace=False):
    existing = read_owned(path, mode, uid, gid)
    if existing is not None:
        if existing == data:
            return
        if not replace:
            raise InstallationError(f"Existing file differs from the installation plan: {path}")
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=".dc24h-install-")
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fchown(stream.fileno(), uid, gid)
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
        if existing is None:
            os.link(temporary, path, follow_symlinks=False)
        else:
            if read_owned(path, mode, uid, gid) != existing:
                raise InstallationError(f"Installed file changed during replacement: {path}")
            os.replace(temporary, path)
        parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    finally:
        Path(temporary).unlink(missing_ok=True)


def directory(path, mode, uid=0, gid=0):
    try:
        path.mkdir(mode=mode)
        os.chown(path, uid, gid)
        path.chmod(mode)
    except FileExistsError:
        pass
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_gid != gid
            or stat.S_IMODE(info.st_mode) != mode):
        raise InstallationError(f"Unexpected ownership or permissions on {path}")


def describe_plan_diff(saved_plan, current_plan, prefix=""):
    """Return a short human-readable list of settings that differ from a recorded plan."""
    diffs = []
    keys = sorted(set(saved_plan) | set(current_plan))
    for key in keys:
        name = f"{prefix}{key}"
        old = saved_plan.get(key)
        new = current_plan.get(key)
        if isinstance(old, dict) and isinstance(new, dict):
            diffs.extend(describe_plan_diff(old, new, prefix=name + "."))
        elif old != new:
            diffs.append(f"{name}: {old!r} -> {new!r}")
    return diffs


def plan_with_added_listeners(plan, hub_settings):
    """Fill newly available listener settings when resuming or upgrading."""
    saved_hub = {"adc_port": hub_settings["adc_port"], **plan.get("hub", {})}
    if saved_hub.get("bind_ipv6") is None:
        saved_hub["bind_ipv6"] = hub_settings["bind_ipv6"]
    return {**plan, "hub": saved_hub}


def publish_installation_record(record, *, replace=False):
    publish(INSTALL_RECORD, (json.dumps(record, indent=2) + "\n").encode(), replace=replace)


def reset_aborted_installation():
    """Remove leftover files from an inactive/aborted previous installation so a fresh install can proceed."""
    if os.path.lexists(APACHE_ENABLED):
        raise InstallationError(
            "Cannot reset while the Stage IV Apache site is enabled. Disable it first (a2dissite dc24h-stage4-webadmin)."
        )
    for unit in (*MANAGED_UNITS, *LEGACY_SERVICES):
        properties = run("systemctl", "show", "--property=ActiveState,DropInPaths", unit,
                         capture_output=True, text=True).stdout.splitlines()
        if "ActiveState=inactive" not in properties or "DropInPaths=" not in properties:
            raise InstallationError(f"Cannot reset while {unit} is active or has drop-ins. Stop it first.")
    if os.path.lexists(CONFIG):
        directory(CONFIG, 0o700)
    saved = read_owned(INSTALL_RECORD)
    paths = install_paths(json.loads(saved)["plan"].get("hub_home") if saved else None)
    paths.check_home()
    targets = (
        CONFIG, *(paths.managed_trees or (paths.hub, paths.hub_state, paths.web_mail, paths.web_auth)),
        *((paths.ssl,) if paths.ssl else ()),
        Path("/opt/dc24h"),
        Path("/opt/dc24h-stage3"),
        Path("/usr/local/share/dc24h/stage4"),
        Path("/usr/local/sbin/dc24h-stage4-init"),
        APACHE_SITE,
        Path("/etc/sysusers.d/dc24h-stage4-webadmin.conf"),
        *(SYSTEMD_DIR / unit for unit in MANAGED_UNITS),
    )
    removed = []
    for target in targets:
        if not os.path.lexists(target):
            continue
        if target.is_dir() and not target.is_symlink():
            shutil.rmtree(target)
        else:
            target.unlink()
        removed.append(str(target))
    run("systemctl", "daemon-reload")
    if removed:
        print("Reset previous inactive installation artifacts: " + ", ".join(removed))


def installation_record(plan, reset_install=False, *, persist=True):
    paths = install_paths(plan.get("hub_home"))
    paths.check_home()
    if reset_install:
        reset_aborted_installation()
    if persist or os.path.lexists(CONFIG):
        directory(CONFIG, 0o700)
    saved = read_owned(INSTALL_RECORD)
    if saved is not None:
        record = json.loads(saved)
        saved_plan = plan_with_added_listeners(record["plan"], plan["hub"])
        if saved_plan != plan:
            diffs = describe_plan_diff(saved_plan, plan)
            details = "; ".join(diffs[:6]) + (" ..." if len(diffs) > 6 else "")
            raise InstallationError(
                f"Settings differ from the installation recorded in {INSTALL_RECORD} ({details}). "
                "Use the original settings to resume, or pass --reset-install (or set RESET_EXISTING_INSTALL=true) "
                "to discard the aborted inactive installation and start fresh."
            )
        record["plan"] = plan
    else:
        legacy = install_paths()
        if (CONFIG.exists() and any(CONFIG.iterdir())) or any(os.path.lexists(path) for path in (
            APACHE_SITE, Path("/opt/dc24h"), Path("/opt/dc24h-stage3"), legacy.hub, legacy.hub_state,
            legacy.web_mail, legacy.web_auth, *paths.managed_trees,
            Path("/usr/local/share/dc24h/stage4"), Path("/usr/local/sbin/dc24h-stage4-init"),
        )):
            raise InstallationError(
                "An existing hub or WebAdmin installation was found. Use the documented upgrade procedure, "
                "or pass --reset-install (or set RESET_EXISTING_INSTALL=true) to discard an aborted inactive installation."
            )
        record = {"plan": plan, "id": secrets.token_hex(32),
                  "web_password": secrets.token_hex(32), "hub_token": secrets.token_hex(32)}
    if os.path.lexists(APACHE_ENABLED):
        raise InstallationError("The Stage IV Apache site is enabled. Review it before attempting an installation.")
    for unit in (*MANAGED_UNITS, *LEGACY_SERVICES):
        properties = run("systemctl", "show", "--property=LoadState,ActiveState,DropInPaths", unit,
                         capture_output=True, text=True).stdout.splitlines()
        if "ActiveState=inactive" not in properties or "DropInPaths=" not in properties:
            raise InstallationError(f"Review the state and drop-ins of {unit} before installation.")
        if (saved is None or unit in (*SPLIT_UNITS, *LEGACY_SERVICES)) and "LoadState=not-found" not in properties:
            raise InstallationError(f"An existing unit needs the documented upgrade procedure: {unit}")
    if persist:
        publish_installation_record(record, replace=saved is not None)
    return record


def bootstrap(record, web, database, hub_user, root_user, db_host, db_port, db_socket, webadmin_owner, admin_email,
              hub_owner, credentials, smtp, hub_owner_cid="", update_hub_db_password=False, *,
              web_scheme="https", existing_database_account=False, keep_owners=False):
    template = (SOURCE / "config/stage4-webadmin-bootstrap.env.example").read_text(encoding="utf-8")
    fields = dict(line.split("=", 1) for line in template.splitlines() if line and not line.startswith("#"))
    if existing_database_account:
        if not keep_owners:
            hub_owner = webadmin_owner
        hub_owner_password = "" if keep_owners else credentials["webadmin_owner"]
        hub_owner_cid = ""
    else:
        hub_owner_password = credentials["hub_owner"]
    fields.update(
        STAGE4_ENVIRONMENT="production", MARIADB_DATABASE=database, MARIADB_APPROVED_DATABASE=database,
        MARIADB_HOST=db_host, MARIADB_PORT=db_port, MARIADB_SOCKET=db_socket,
        MARIADB_ROOT_USERNAME=root_user, MARIADB_ROOT_PASSWORD=credentials["root"],
        MARIADB_APP_USERNAME=f"dc24h_{record['id'][:8]}_production", MARIADB_APP_PASSWORD=record["web_password"],
        MARIADB_HUB_USERNAME=hub_user, MARIADB_HUB_PASSWORD=credentials["hub_db"],
        MARIADB_HUB_UPDATE_PASSWORD="true" if update_hub_db_password else "false",
        ADMIN_USERNAME=webadmin_owner, ADMIN_EMAIL=admin_email, ADMIN_INITIAL_PASSWORD=credentials["webadmin_owner"],
        HUB_OWNER_USERNAME=hub_owner, HUB_OWNER_PASSWORD=hub_owner_password,
        SMTP_PASSWORD=credentials["smtp"],
        WEBADMIN_HOST=web.domain, WEBADMIN_PUBLIC_PORT=web.port, WEBADMIN_BIND_IPV4=web.bind_ipv4,
        INSTALLATION_ID=record["id"], OWNER_ADC_CID=hub_owner_cid, **smtp,
    )
    if existing_database_account:
        # A selected older release can still expect the two Owner aliases.
        fields.update(
            MARIADB_EXISTING_USER="true", MARIADB_APP_USERNAME=hub_user, MARIADB_APP_PASSWORD=credentials["hub_db"],
            MARIADB_ROOT_USERNAME=hub_user, MARIADB_ROOT_PASSWORD=credentials["hub_db"],
            WEBADMIN_HTTPS="true" if web_scheme == "https" else "false",
            HUB_OWNER_SHARED="true" if webadmin_owner == hub_owner else "false",
            KEEP_OWNERS="true" if keep_owners else "false",
        )
    if existing_database_account and keep_owners and smtp:
        fields["SMTP_REPLACE"] = "true"
    if hub_home := record.get("plan", {}).get("hub_home"):
        fields["HUB_HOME"] = hub_home
    run("/usr/local/sbin/dc24h-stage4-init", "--stdin",
        input="".join(f"{field}={value}\n" for field, value in fields.items()).encode("utf-8"))


def release_metadata(source=None):
    """Read the hub and WebAdmin release name and versions from the checked-out source tree."""
    source = SOURCE if source is None else source
    cmake_text = (source / "CMakeLists.txt").read_text(encoding="utf-8")
    status_text = (source / "webadmin/src/lib/status.ts").read_text(encoding="utf-8")
    hub_ver = re.search(r'set\(DC24H_VERSION\s+"([^"]+)"\)', cmake_text)
    rel_name = re.search(r'set\(DC24H_RELEASE_NAME\s+"([^"]+)"\)', cmake_text)
    web_ver = re.search(r'export const WEBADMIN_VERSION\s*=\s*"([^"]+)"', status_text)
    web_name = re.search(r'export const WEBADMIN_RELEASE_NAME\s*=\s*"([^"]+)"', status_text)
    if not hub_ver or not rel_name or not web_ver or not web_name:
        raise InstallationError("Cannot determine hub or WebAdmin release version from source tree.")
    if hub_ver.group(1) != web_ver.group(1) or rel_name.group(1) != web_name.group(1):
        raise InstallationError("Hub and WebAdmin release metadata differ.")
    release_name = f"dc24h.eu {rel_name.group(1)}"
    git_commit = None
    git_res = subprocess.run(["git", "-C", str(source), "rev-parse", "HEAD"],
                             env=COMMAND_ENV, capture_output=True, text=True)
    if git_res.returncode == 0 and re.fullmatch(r"[0-9a-f]{40}", git_res.stdout.strip()):
        git_commit = git_res.stdout.strip()
    return {
        "release_name": release_name,
        "hub_version": hub_ver.group(1),
        "webadmin_version": web_ver.group(1),
        "db_schema_version": release_name,
        "git_commit": git_commit,
    }


def describe_installed_file(component, path_str, source_path, is_secret):
    """Inspect an installed regular file on disk and return its DB inventory record."""
    info = os.lstat(path_str)
    npm_link = (stat.S_ISLNK(info.st_mode) and source_path == "generated:npm-ci-link"
                and Path("/opt/dc24h/webadmin/node_modules") in Path(path_str).parents)
    if not stat.S_ISREG(info.st_mode) and not npm_link:
        raise InstallationError(f"Expected regular installed file: {path_str}")
    digest = None
    if npm_link:
        # The database stores a link-target digest, never dereferences the link.
        target = os.readlink(path_str)
        if Path(target).is_absolute() or not Path(path_str).resolve(strict=True).is_relative_to(
                Path("/opt/dc24h/webadmin/node_modules")):
            raise InstallationError("Unsafe npm dependency symlink")
        digest = hashlib.sha256(os.fsencode(target)).hexdigest()
    elif not is_secret:
        hasher = hashlib.sha256()
        with open(path_str, "rb") as stream:
            for chunk in iter(lambda: stream.read(65536), b""):
                hasher.update(chunk)
        digest = hasher.hexdigest()
    try:
        owner_user = pwd.getpwuid(info.st_uid).pw_name
    except KeyError:
        owner_user = str(info.st_uid)
    try:
        owner_group = grp.getgrgid(info.st_gid).gr_name
    except KeyError:
        owner_group = str(info.st_gid)
    return {
        "component": component,
        "installed_path": path_str,
        "source_path": source_path,
        "sha256": digest,
        "file_size": info.st_size,
        "file_mode": f"{stat.S_IMODE(info.st_mode):04o}",
        "owner_user": owner_user,
        "owner_group": owner_group,
        "is_secret": bool(is_secret),
    }


def record_inventory(record, db_host, db_port, db_socket, database, root_user, root_password, manifest_entries,
                     *, source=None):
    """Persist release/schema versions and every installed/copied file path in MariaDB for future upgrades."""
    paths = install_paths(record["plan"].get("hub_home"))
    selected_source = SOURCE if source is None else source
    unit = units_for_release(selected_source)[0]
    extra_entries = [
        {"component": "config", "installed_path": str(paths.hub / "dc24h.ini"),
         "source_path": "generated:dc24h.ini", "is_secret": False},
        {"component": "systemd", "installed_path": str(SYSTEMD_DIR / unit),
         "source_path": f"config/{unit}.example", "is_secret": False},
        {"component": "config", "installed_path": str(paths.hub_state / "database.password"),
         "source_path": "generated:hub-db-password", "is_secret": True},
        {"component": "config", "installed_path": str(paths.hub_state / "api.token"),
         "source_path": "generated:hub-api-token", "is_secret": True},
        {"component": "config", "installed_path": str(paths.hub_state / "adc.key"),
         "source_path": "generated:hub-adc-key", "is_secret": True},
        {"component": "config", "installed_path": str(INSTALL_RECORD),
         "source_path": "generated:installer.json", "is_secret": True},
        {"component": "config", "installed_path": str(paths.web_config / "stage4-runtime.json"),
         "source_path": "generated:stage4-runtime.json", "is_secret": True},
        {"component": "config", "installed_path": str(paths.web_config / "stage4-activation.env"),
         "source_path": "generated:stage4-activation.env", "is_secret": False},
        {"component": "config", "installed_path": str(paths.web_config / "stage4-auth-key"),
         "source_path": "generated:stage4-auth-key", "is_secret": True},
        {"component": "config", "installed_path": str(paths.web_mail / ".msmtprc"),
         "source_path": "generated:msmtprc", "is_secret": True},
        {"component": "config", "installed_path": str(paths.web_auth / "auth-db.password"),
         "source_path": "generated:stage4-auth-db-password", "is_secret": True},
        {"component": "config", "installed_path": str(paths.web_auth / "api.token"),
         "source_path": "generated:stage4-auth-api-token", "is_secret": True},
        {"component": "config", "installed_path": str(paths.web_auth / "auth.ini"),
         "source_path": "generated:stage4-auth.ini", "is_secret": False},
    ]
    if paths.home:
        extra_entries.append({"component": "config", "installed_path": str(paths.hub / "motd"),
                              "source_path": "generated:motd", "is_secret": False})
    features = release_features(selected_source)
    if features["profile"]:
        extra_entries.append({"component": "config", "installed_path": str(paths.hub_profile_file),
                              "source_path": "generated:hub-profile", "is_secret": False})
    elif features["name"]:
        extra_entries.append({"component": "config", "installed_path": str(paths.hub_name_file),
                              "source_path": "generated:hub-name", "is_secret": False})
    if features["language"]:
        for code in ("us", "pl"):
            extra_entries.append({"component": "config", "installed_path": str(paths.hub_language / code / "messages.tsv"),
                                  "source_path": f"languages/{code}/messages.tsv", "is_secret": False})
    if (selected_source / "include/dc24h/configuration/hublist.hpp").is_file():
        extra_entries.append({"component": "config", "installed_path": str(paths.hub_state / "hublist.ini"),
                              "source_path": "generated:hublist", "is_secret": False})
    seen = set()
    files = []
    for entry in (*manifest_entries, *extra_entries):
        path_str = entry["installed_path"]
        if path_str in seen or not os.path.lexists(path_str):
            raise InstallationError(f"Missing or duplicate required installed file: {path_str}")
        seen.add(path_str)
        files.append(describe_installed_file(
            entry["component"], path_str, entry.get("source_path"), entry.get("is_secret", False)))
    meta = release_metadata(source) if source is not None else release_metadata()
    payload = {
        "database": {
            "name": database,
            "host": db_host,
            "port": int(db_port),
            "socket": db_socket,
            "user": root_user,
            "password": root_password,
        },
        "installation_id": record["id"],
        **meta,
        "files": files,
    }
    # Node's standard input can be a nonblocking pipe. The inventory can
    # exceed a pipe buffer, so provide it through an anonymous private file.
    with tempfile.TemporaryFile() as inventory:
        inventory.write((json.dumps(payload) + "\n").encode("utf-8"))
        inventory.seek(0)
        output = run("/usr/local/sbin/dc24h-stage4-init", "--record-inventory",
                     stdin=inventory, capture_output=True).stdout.decode("utf-8")
    return json.loads(output)


def db_operation(mode, db_host, db_port, db_socket, database, root_user, root_password, extra=None):
    """Run a root-only database helper operation via dc24h-stage4-init over stdin."""
    payload = {
        "database": {
            "name": database,
            "host": db_host,
            "port": int(db_port),
            "socket": db_socket,
            "user": root_user,
            "password": root_password,
        },
        **(extra or {}),
    }
    output = run("/usr/local/sbin/dc24h-stage4-init", mode,
                 input=(json.dumps(payload) + "\n").encode("utf-8"),
                 capture_output=True).stdout.decode("utf-8")
    return json.loads(output)


def _quote_ini_value(value):
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def backup_existing_database(db_host, db_port, db_socket, database, root_user, root_password):
    """Create a root-only SQL dump of a pre-existing database before clearing it."""
    directory(BACKUP_DIR, 0o700)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    backup_path = BACKUP_DIR / f"{database}-preinstall-{stamp}.sql"
    suffix = 1
    while os.path.lexists(backup_path):
        backup_path = BACKUP_DIR / f"{database}-preinstall-{stamp}-{suffix}.sql"
        suffix += 1
    client_lines = ["[client]", f"user={_quote_ini_value(root_user)}"]
    if root_password:
        client_lines.append(f"password={_quote_ini_value(root_password)}")
    if db_socket:
        client_lines.append(f"socket={_quote_ini_value(db_socket)}")
    else:
        client_lines.append("protocol=TCP")
        client_lines.append(f"host={_quote_ini_value(db_host)}")
        client_lines.append(f"port={int(db_port)}")
    cnf_fd, cnf_path = tempfile.mkstemp(dir=BACKUP_DIR, prefix=".dc24h-dump-cnf-")
    dump_fd, dump_tmp = tempfile.mkstemp(dir=BACKUP_DIR, prefix=".dc24h-dump-sql-")
    try:
        with os.fdopen(cnf_fd, "wb") as cnf_stream:
            os.fchmod(cnf_stream.fileno(), 0o600)
            cnf_stream.write(("\n".join(client_lines) + "\n").encode("utf-8"))
            cnf_stream.flush()
        with os.fdopen(dump_fd, "wb") as dump_stream:
            os.fchmod(dump_stream.fileno(), 0o600)
            run("mariadb-dump", f"--defaults-extra-file={cnf_path}", "--single-transaction",
                "--routines", "--events", "--triggers", "--databases", database, stdout=dump_stream)
            dump_stream.flush()
            os.fsync(dump_stream.fileno())
        info = os.lstat(dump_tmp)
        if info.st_size == 0:
            raise InstallationError(f"Backup dump of database {database} is empty.")
        hasher = hashlib.sha256()
        with open(dump_tmp, "rb") as stream:
            for chunk in iter(lambda: stream.read(65536), b""):
                hasher.update(chunk)
        os.link(dump_tmp, backup_path, follow_symlinks=False)
        return {"path": str(backup_path), "sha256": hasher.hexdigest(), "size": info.st_size}
    finally:
        for temp_path in (cnf_path, dump_tmp):
            try:
                os.unlink(temp_path)
            except FileNotFoundError:
                pass


def prepare_existing_database(record, db_host, db_port, db_socket, database, root_user, root_password,
                              reset_existing_db, import_existing_users, interactive=True):
    """If the target database already has data from another installation, back it up, optionally export users, and wipe it."""
    inspection = db_operation(
        "--inspect-db", db_host, db_port, db_socket, database, root_user, root_password,
        {"installation_id": record["id"]},
    )
    existing_objects = (
        inspection["table_count"] + inspection["view_count"]
        + inspection["routine_count"] + inspection["event_count"]
    )
    if not inspection["exists"] or inspection["is_same_installation"] or existing_objects == 0:
        return None, None
    print(f"Existing database '{database}' contains {inspection['table_count']} tables, "
          f"{inspection['view_count']} views, {inspection['routine_count']} routines, "
          f"{inspection['event_count']} events.")
    if not reset_existing_db:
        if not interactive:
            raise InstallationError(
                f"Database '{database}' is not empty. Set MARIADB_RESET_EXISTING=true in the config file to back up and recreate it."
            )
        if not confirm(f"Back up '{database}' to {BACKUP_DIR} and wipe all existing objects before recreating tables"):
            raise InstallationError(f"Database '{database}' is not empty; installation cancelled without modifying data.")
        if inspection["has_dc24h_accounts"] and inspection["non_owner_accounts"] > 0:
            import_existing_users = confirm(
                f"Import {inspection['non_owner_accounts']} existing non-owner dc24h users "
                "(accounts, passwords, emails, identities, bans) into the new database",
                default=True,
            )
    backup_info = backup_existing_database(db_host, db_port, db_socket, database, root_user, root_password)
    print(f"Pre-install database backup saved: {backup_info['path']} ({backup_info['size']} bytes, sha256={backup_info['sha256']})")
    exported_users = None
    if import_existing_users and inspection["has_dc24h_accounts"]:
        exported_users = db_operation(
            "--export-users", db_host, db_port, db_socket, database, root_user, root_password,
        )
        print(f"Exported {len(exported_users['accounts'])} non-owner users, "
              f"{len(exported_users['credentials'])} password verifiers, "
              f"{len(exported_users['emails'])} emails, "
              f"{len(exported_users['identities'])} hub identities and "
              f"{len(exported_users['bans'])} bans before clearing '{database}'.")
    cleared = db_operation(
        "--clear-db", db_host, db_port, db_socket, database, root_user, root_password,
    )
    print(f"Cleared '{database}' ({cleared['dropped_tables']} tables, {cleared['dropped_views']} views, "
          f"{cleared['dropped_routines']} routines, {cleared['dropped_events']} events removed).")
    return backup_info, exported_users


def hub_identity():
    identity = pwd.getpwnam("dc24h-stage3")
    if not identity.pw_uid or not identity.pw_gid:
        raise InstallationError("A dedicated non-root hub identity is required.")
    return identity.pw_uid, identity.pw_gid


def create_hub_user(paths):
    home = paths.home or paths.hub_state
    run("systemd-sysusers", "--inline", f'u dc24h-stage3 - "dc24h ADCS hub" {home} /usr/sbin/nologin')


def adc_key(record):
    """Stable per-installation key that seals ADC passwords; kept only in the hub-owned key file."""
    return hmac.new(bytes.fromhex(record["hub_token"]), b"dc24h-adc-key-v1:" + record["id"].encode("ascii"),
                    hashlib.sha256).hexdigest()


def prepare_hub_state(record, hub_password, *, replace=False):
    """Create the hub private state before WebAdmin initialization enrolls the Owner hub credential."""
    paths = install_paths(record["plan"].get("hub_home"))
    paths.check_home(create=True)
    uid, gid = hub_identity()
    if paths.home:
        for path in paths.managed_trees:
            directory(path, 0o755)
    else:
        directory(paths.hub, 0o750, gid=gid)
    directory(paths.hub_state, 0o700, uid, gid)
    publish(paths.hub_state / "database.password", hub_password.encode("utf-8"), uid=uid, gid=gid, replace=replace)
    publish(paths.hub_state / "api.token", record["hub_token"].encode("ascii"), uid=uid, gid=gid, replace=replace)
    publish(paths.hub_state / "adc.key", adc_key(record).encode("ascii"), uid=uid, gid=gid, replace=replace)


def install_hub(hub, database, user, db_host, db_port, db_socket, *,
                trusted_certificate=True, source=None, replace=False, hub_home=None, hub_name=DEFAULT_HUB_NAME):
    uid, gid = hub_identity()
    paths = install_paths(hub_home)
    source = SOURCE if source is None else source
    unit_file = SYSTEMD_DIR / units_for_release(source)[0]
    tls_directory = "/run/dc24h-stage3-api" if unit_file == HUB_UNIT else f"/run/credentials/{unit_file.name}"
    db_location = f"socket = {db_socket}" if db_socket else f"socket =\nhost = {db_host}\nport = {db_port}"
    bind_addresses = hub.bind_addresses()
    adc_listeners = "listen = none"
    if hub.adc_port != "none":
        adc_listeners = "\n".join(f"listen = {listener_address(address, hub.adc_port)}" for address in bind_addresses)
    adcs_listeners = "\n".join(f"adcs_listen = {listener_address(address, hub.port)}" for address in bind_addresses)
    config = f"""[network]
{adc_listeners}
{adcs_listeners}

[tls]
certificate = {tls_directory}/adcs-chain.pem
private_key = {tls_directory}/adcs-key.pem

[database]
enabled = on
{db_location}
name = {database}
user = {user}
password_file = {paths.hub_state}/database.password

[api]
enabled = on
socket = /run/dc24h-stage3-api/hub.sock
token_file = {paths.hub_state}/api.token

[authentication]
enabled = on
key_file = {paths.hub_state}/adc.key
max_accounts = 1024
require_tls = on
"""
    if paths.home:
        config += "\n[chat]\nmotd_file = motd\n"
        motd = paths.hub / "motd"
        if not os.path.lexists(motd):
            publish(motd, read_owned(paths.hub / "motd.txt", 0o644) or b"", 0o644)
    features = release_features(source)
    if features["profile"]:
        if read_owned(paths.hub_profile_file, uid=uid, gid=gid) is None:
            legacy = read_owned(paths.hub_name_file, uid=uid, gid=gid)
            name = legacy.decode("utf-8").removesuffix("\n").removesuffix("\r") if legacy is not None else hub_name
            if not valid_hub_name(name):
                raise InstallationError("Invalid HUB_NAME")
            profile = f"name={name}\ndescription={DEFAULT_HUB_DESCRIPTION}\ntopic=\n"
            publish(paths.hub_profile_file, profile.encode("utf-8"), uid=uid, gid=gid)
        config += f"\n[hub]\nprofile_file = {paths.hub_profile_file}\n"
        if features["language"]:
            config += "language_directory = language\n"
            directory(paths.hub_language, 0o755)
            for code in ("us", "pl"):
                pack = paths.hub_language / code
                directory(pack, 0o755)
                catalog = pack / "messages.tsv"
                if not os.path.lexists(catalog):
                    publish(catalog, (source / "languages" / code / catalog.name).read_bytes(), 0o644)
    elif features["name"]:
        if not valid_hub_name(hub_name):
            raise InstallationError("Invalid HUB_NAME")
        if read_owned(paths.hub_name_file, uid=uid, gid=gid) is None:
            publish(paths.hub_name_file, (hub_name + "\n").encode("utf-8"), uid=uid, gid=gid)
        config += f"\n[hub]\nname_file = {paths.hub_name_file}\n"
    if (source / "include/dc24h/configuration/hublist.hpp").is_file():
        hublist = paths.hub_state / "hublist.ini"
        if read_owned(hublist, uid=uid, gid=gid) is None:
            data = f"[hublist]\nenabled = off\n\n[hublist.identity]\naddress = adcs://{hub.domain}:{hub.port}\n"
            publish(hublist, data.encode("ascii"), uid=uid, gid=gid)
        config += f"\n[hublist]\nsettings_file = {hublist}\n"
    publish(paths.hub / "dc24h.ini", config.encode(), 0o640, gid=gid, replace=replace)
    unit = (source / "config" / f"{unit_file.name}.example").read_text(encoding="utf-8")
    needs_bind_capability = any(int(tcp_port) < 1024 for _, tcp_port in hub.listener_ports())
    store = certificate_store(paths, source)
    managed_tls = store and Path(hub.fullchain).parent == store.current("hub")
    write_paths = (paths.hub_state, paths.web_auth, paths.web_mail, *((paths.ssl,) if managed_tls else ()))
    if paths.home and unit_file == HUB_UNIT:
        logs = paths.home / "logs"
        directory(logs, 0o700, uid, gid)
        write_paths += (logs,)
    replacements = {
        "@HUB_HOSTNAME@": hub.domain if trusted_certificate else "",
        "@HUB_FULLCHAIN@": hub.fullchain, "@HUB_KEY@": hub.private_key,
        "@HUB_CAPABILITY@": "CAP_NET_BIND_SERVICE" if needs_bind_capability else "",
        "@HUB_BIND_LOW_PORT@": "yes" if needs_bind_capability else "no",
        "@HUB_HOME@": str(paths.home or ""),
        "@MANAGED_CERTIFICATES@": "yes" if managed_tls else "no",
        "@WEBADMIN_CONFIG@": str(paths.web_config),
        "@DATA_WRITE_PATHS@": " ".join(map(str, write_paths)),
    }
    for field, value in replacements.items():
        unit = unit.replace(field, value)
    if paths.home and paths.home.is_relative_to("/home"):
        unit = unit.replace("ProtectHome=true", f"ProtectHome=tmpfs\nBindPaths={paths.home}")
    publish(unit_file, unit.encode(), 0o644, replace=replace)
    help_text = run("systemd-analyze", "--help", capture_output=True, text=True).stdout
    verify_args = ["--recursive-errors=no"] if "--recursive-errors=" in help_text else []
    run("systemd-analyze", *verify_args, "verify", str(unit_file))
    run("runuser", "-u", "dc24h-stage3", "--", "/opt/dc24h/bin/dc24h",
        "--config", str(paths.hub / "dc24h.ini"), "--database-status")
    run("systemctl", "daemon-reload")


def default_node_dir():
    for candidate in ("/opt/node24-release", "/usr"):
        node_bin = Path(candidate) / "bin/node"
        npm_bin = Path(candidate) / "bin/npm"
        if node_bin.is_file() and npm_bin.is_file():
            probe = subprocess.run([str(node_bin), "--version"], env=COMMAND_ENV, capture_output=True, text=True)
            if probe.returncode == 0 and probe.stdout.startswith("v24."):
                return candidate
    return "/opt/node24-release"


def parse_bool(value, key):
    low = value.strip().lower()
    if low in {"true", "1", "yes", "y", "on"}:
        return True
    if low in {"false", "0", "no", "n", "off"}:
        return False
    raise InstallationError(f"Invalid boolean value for {key}")


def valid_credentials_output_path(value):
    return (
        bool(re.fullmatch(r"/[a-zA-Z0-9._/-]+\.txt", value))
        and ".." not in Path(value).parts
    )


def parse_config_file(config_path):
    """Read a KEY=value installer configuration file safely without following symlinks."""
    path = Path(config_path)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as error:
        raise InstallationError(f"Cannot open installer config file {path}: {error.strerror}") from None
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > 65536:
            raise InstallationError(f"Installer config file must be a regular file under 64 KiB: {path}")
        if info.st_uid != os.geteuid():
            raise InstallationError(f"Installer config file must be owned by the invoking user (root): {path}")
        if stat.S_IMODE(info.st_mode) & 0o077:
            os.fchmod(stream.fileno(), 0o600)
        data = stream.read(65537)
        if len(data) > 65536:
            raise InstallationError("Installer config file exceeds 64 KiB")
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            raise InstallationError("Installer config file must be valid UTF-8") from None
    values = {}
    for line_no, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in raw_line:
            raise InstallationError(f"Malformed line {line_no} in {path}")
        key, val = raw_line.split("=", 1)
        key = key.strip()
        if key not in CONFIG_KEYS:
            raise InstallationError(f"Unknown configuration key at line {line_no} in {path}")
        if key.endswith("_PASSWORD") and val != val.strip():
            raise InstallationError(f"Surrounding whitespace is not allowed for {key}")
        val = val.strip()
        if key in values:
            raise InstallationError(f"Duplicate configuration key {key!r} at line {line_no} in {path}")
        values[key] = val
    return values


def smtp_settings(cfg):
    """Resolve explicit TLS mode and the matching default submission port."""
    direct = parse_bool(cfg["SMTP_SSL"], "SMTP_SSL") if "SMTP_SSL" in cfg else None
    starttls = parse_bool(cfg["SMTP_STARTTLS"], "SMTP_STARTTLS") if "SMTP_STARTTLS" in cfg else None
    if direct is not None and starttls is not None and direct == starttls:
        raise InstallationError("SMTP_SSL and SMTP_STARTTLS specify conflicting TLS modes")
    if starttls is None:
        starttls = not direct if direct is not None else False
    selected_port = cfg.get("SMTP_PORT", "") or ("587" if starttls else "465")
    if not port(selected_port):
        raise InstallationError("Invalid configuration value for SMTP_PORT")
    return selected_port, "true" if starttls else "false"


def load_install_settings_from_config(config_path, detected_cpus, *, require_tls_inputs=True):
    """Validate installer settings; account and SMTP passwords must be explicit."""
    cfg = parse_config_file(config_path)
    certificate_path = tls_path if require_tls_inputs else tls_path_syntax

    def req(key, validator, default=None):
        val = cfg.get(key, "")
        if not val and default is not None:
            val = default
        if not validator(val):
            raise InstallationError(f"Invalid configuration value for {key}")
        return val

    auto_install_packages = parse_bool(cfg.get("INSTALL_MISSING_PACKAGES", "true"), "INSTALL_MISSING_PACKAGES")
    reset_existing_install = parse_bool(cfg.get("RESET_EXISTING_INSTALL", "false"), "RESET_EXISTING_INSTALL")
    node_dir = req("NODE_DIR", lambda v: v.startswith("/") and (Path(v) / "bin/node").is_file()
                   and (Path(v) / "bin/npm").is_file(), default_node_dir())
    node_dir = str(Path(node_dir).resolve())
    jobs_raw = cfg.get("BUILD_JOBS", "auto") or "auto"
    jobs = detected_cpus if jobs_raw.lower() == "auto" else jobs_raw
    if not re.fullmatch(r"[1-9][0-9]{0,8}", jobs):
        raise InstallationError("Invalid configuration value for BUILD_JOBS")

    web_domain = req("WEBADMIN_DOMAIN", dns_name).lower()
    web_pub_raw = cfg.get("WEBADMIN_PUBLIC_IPV4", "")
    web_pub = detect_wan_ipv4() if web_pub_raw.lower() in {"", "auto", "wan"} else req("WEBADMIN_PUBLIC_IPV4", ipv4)
    web_bind = resolve_bind_ipv4(cfg.get("WEBADMIN_BIND_IPV4", "auto"), web_pub, "WEBADMIN_BIND_IPV4")
    web_port = req("WEBADMIN_PORT", listener_port, "7178")
    cert_dir = f"/etc/letsencrypt/live/{web_domain}"
    web_chain = req("WEBADMIN_TLS_FULLCHAIN", certificate_path, f"{cert_dir}/fullchain.pem")
    web_key = req("WEBADMIN_TLS_PRIVATE_KEY", certificate_path, f"{cert_dir}/privkey.pem")
    web = Endpoint(web_domain, web_pub, web_bind, web_port, web_chain, web_key)

    reuse = parse_bool(cfg.get("HUB_REUSE_WEBADMIN", "true"), "HUB_REUSE_WEBADMIN")
    if reuse:
        hub_domain, hub_pub = web.domain, web.public_ipv4
        chain_default, key_default = web.fullchain, web.private_key
    else:
        hub_domain = req("HUB_DOMAIN", dns_name).lower()
        hub_pub_raw = cfg.get("HUB_PUBLIC_IPV4", "")
        hub_pub = detect_wan_ipv4() if hub_pub_raw.lower() in {"", "auto", "wan"} else req("HUB_PUBLIC_IPV4", ipv4)
        hub_cert_dir = f"/etc/letsencrypt/live/{hub_domain}"
        chain_default, key_default = f"{hub_cert_dir}/fullchain.pem", f"{hub_cert_dir}/privkey.pem"
    hub_chain = req("HUB_TLS_FULLCHAIN", certificate_path, chain_default)
    hub_key = req("HUB_TLS_PRIVATE_KEY", certificate_path, key_default)
    hub_bind_raw = cfg.get("HUB_BIND_IPV4", "")
    if reuse and not hub_bind_raw:
        hub_bind = web.bind_ipv4
    else:
        hub_bind = resolve_bind_ipv4(hub_bind_raw or "auto", hub_pub, "HUB_BIND_IPV4")
    hub_port = req("HUB_PORT", listener_port, "1512")
    adc_port = req("HUB_ADC_PORT", valid_adc_port, default_adc_port(web_port, hub_port)).lower()
    hub_bind_ipv6 = resolve_bind_ipv6(cfg.get("HUB_BIND_IPV6", "auto"))
    hub = HubEndpoint(hub_domain, hub_pub, hub_bind, hub_port, hub_chain, hub_key, adc_port, hub_bind_ipv6)
    validate_listener_conflicts(web, hub)
    hub_home = req("HUB_HOME", lambda value: not value or valid_hub_home(value)) or None
    hub_name = req("HUB_NAME", lambda value: not value or valid_hub_name(value)) or None

    db_host = req("MARIADB_HOST", lambda v: re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}", v) is not None, "127.0.0.1")
    db_port = req("MARIADB_PORT", port, "3306")
    local_db = db_host in {"127.0.0.1", "localhost"}
    raw_socket = cfg.get("MARIADB_SOCKET", "/run/mysqld/mysqld.sock" if local_db else "none")
    if raw_socket == "" or raw_socket.lower() == "none":
        db_socket = ""
    elif re.fullmatch(r"/run/(?:[a-z0-9_-]+/)+[a-z0-9_.-]+\.sock", raw_socket):
        db_socket = raw_socket
    else:
        raise InstallationError("Invalid configuration value for MARIADB_SOCKET")

    database = req("MARIADB_DATABASE", lambda v: SQL_IDENTIFIER.fullmatch(v) is not None and v not in RESERVED_DATABASES, "dc24h")
    reset_existing_db = parse_bool(cfg.get("MARIADB_RESET_EXISTING", "false"), "MARIADB_RESET_EXISTING")
    import_existing_users = parse_bool(cfg.get("MARIADB_IMPORT_EXISTING_USERS", "true"), "MARIADB_IMPORT_EXISTING_USERS") if reset_existing_db else False
    hub_user = req("MARIADB_HUB_USER", lambda v: SQL_IDENTIFIER.fullmatch(v) is not None and v not in RESERVED_USERS, "dc24h_hub")
    root_user = req("MARIADB_ROOT_USER", lambda v: SQL_IDENTIFIER.fullmatch(v) is not None and v != hub_user, "root")
    root_password = cfg.get("MARIADB_ROOT_PASSWORD", "")
    if root_password and not validate_password_value(root_password, 0):
        raise InstallationError("Invalid configuration value for MARIADB_ROOT_PASSWORD")

    webadmin_owner = req("WEBADMIN_OWNER_LOGIN", lambda v: ACCOUNT_LOGIN.fullmatch(v) is not None and v.lower() != "guest")
    admin_email = req("WEBADMIN_OWNER_EMAIL", lambda v: len(v) <= 254 and ".." not in v and MAILBOX.fullmatch(v) is not None, "admin@dc24h.eu").lower()
    hub_owner = req("HUB_OWNER_LOGIN", lambda v: ACCOUNT_LOGIN.fullmatch(v) is not None and v.lower() != "guest" and v.lower() != webadmin_owner.lower())
    hub_owner_cid = cfg.get("HUB_OWNER_CID", "")
    if hub_owner_cid and not ADC_CID.fullmatch(hub_owner_cid):
        raise InstallationError("Invalid configuration value for HUB_OWNER_CID")

    smtp_host = req("SMTP_HOST", lambda v: re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}", v) is not None)
    smtp_port, smtp_starttls = smtp_settings(cfg)
    smtp_username = req("SMTP_USERNAME", lambda v: re.fullmatch(r"[a-zA-Z0-9@._+%-]{1,254}", v) is not None, "admin@dc24h.eu")
    smtp_password = cfg.get("SMTP_PASSWORD", "")
    if not validate_password_value(smtp_password, 12):
        raise InstallationError("Invalid configuration value for SMTP_PASSWORD (must be an existing SMTP password, min 12 chars)")

    def require_password(key, minimum):
        raw = cfg.get(key, "")
        if not raw or raw.lower() == "auto" or not validate_password_value(raw, minimum):
            raise InstallationError(
                f"Invalid configuration value for {key} (set an explicit password in the config file, min {minimum} chars, at least 8 distinct characters)"
            )
        return raw

    webadmin_owner_pw = require_password("WEBADMIN_OWNER_PASSWORD", 15)
    hub_owner_pw = require_password("HUB_OWNER_PASSWORD", 15)
    hub_db_pw = require_password("MARIADB_HUB_PASSWORD", 20)

    credentials = {"webadmin_owner": webadmin_owner_pw, "hub_owner": hub_owner_pw,
                   "hub_db": hub_db_pw, "root": root_password, "smtp": smtp_password}
    validate_distinct_passwords(credentials)

    raw_creds_out = cfg.get("CREDENTIALS_OUTPUT_FILE", "")
    if raw_creds_out:
        if not valid_credentials_output_path(raw_creds_out):
            raise InstallationError("Invalid configuration value for CREDENTIALS_OUTPUT_FILE")
        credentials_output = raw_creds_out
    else:
        credentials_output = ""
    return {
        "auto_install_packages": auto_install_packages,
        "reset_existing_install": reset_existing_install,
        "node_dir": node_dir,
        "jobs": jobs,
        "web": web,
        "hub": hub,
        "hub_home": hub_home,
        "hub_name": hub_name,
        "db_host": db_host,
        "db_port": db_port,
        "local_db": local_db,
        "db_socket": db_socket,
        "database": database,
        "reset_existing_db": reset_existing_db,
        "import_existing_users": import_existing_users,
        "hub_user": hub_user,
        "root_user": root_user,
        "webadmin_owner": webadmin_owner,
        "admin_email": admin_email,
        "hub_owner": hub_owner,
        "hub_owner_cid": hub_owner_cid,
        "smtp": {
            "SMTP_HOST": smtp_host,
            "SMTP_PORT": smtp_port,
            "SMTP_USERNAME": smtp_username,
            "SMTP_STARTTLS": smtp_starttls,
        },
        "credentials": credentials,
        "credentials_output": credentials_output,
    }


def write_credentials_file(output_path, meta, web, hub, db_host, db_port, db_socket, database, hub_user,
                           webadmin_owner, admin_email, hub_owner, hub_owner_cid, credentials, smtp):
    """Atomically write configured account details to a root-only 0600 .txt file."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    origin = "https://" + web.domain + (":" + web.port if web.port != "443" else "")
    db_target = f"socket {db_socket}" if db_socket else f"{db_host}:{db_port}"
    smtp_mode = "SSL/TLS (direct)" if smtp["SMTP_STARTTLS"] == "false" else "STARTTLS"
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    adc_guest_address = []
    if hub.adc_port != "none":
        adc_guest_address = [f"ADC guest address: adc://{hub.domain}:{hub.adc_port}", ""]

    lines = [
        f"dc24h.eu Installation Credentials - {meta['release_name']}",
        f"Saved: {stamp}",
        f"Hub version: {meta['hub_version']} | WebAdmin version: {meta['webadmin_version']} | DB schema: {meta['db_schema_version']}",
        "",
        "[WebAdmin Owner]",
        f"URL:      {origin}",
        f"Login:    {webadmin_owner}",
        f"Email:    {admin_email}",
        f"Password: {credentials['webadmin_owner']}",
        "",
        *adc_guest_address,
        "[ADCS Hub Owner]",
        f"Address:  adcs://{hub.domain}:{hub.port}",
        f"Login:    {hub_owner}",
        f"CID:      {hub_owner_cid or '(not enrolled yet)'}",
        f"Password: {credentials['hub_owner']}",
        "",
        "[Hub MariaDB Account]",
        f"Target:   {db_target}",
        f"Database: {database}",
        f"Login:    {hub_user}",
        f"Password: {credentials['hub_db']}",
        "",
        "[SMTP]",
        f"Server:   {smtp['SMTP_HOST']}:{smtp['SMTP_PORT']} ({smtp_mode})",
        f"Login:    {smtp['SMTP_USERNAME']}",
        "",
        "Keep this file private (mode 0600, root:root) and move it to a secure password manager.",
    ]
    data = ("\n".join(lines) + "\n").encode("utf-8")
    fd, temporary = tempfile.mkstemp(dir=target.parent, prefix=".dc24h-creds-")
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchown(stream.fileno(), 0, 0)
            os.fchmod(stream.fileno(), 0o600)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, target)
    except Exception:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise
    return str(target)


def validate_distinct_passwords(credentials):
    if len({credentials["webadmin_owner"], credentials["hub_owner"], credentials["hub_db"], credentials["smtp"]}) != 4:
        raise InstallationError("Use distinct WebAdmin Owner, Hub Owner, hub database and SMTP passwords.")


def validate_node_version(node_dir):
    version = run(node_dir + "/bin/node", "--version", capture_output=True, text=True).stdout
    if not version.startswith("v24."):
        raise InstallationError("Node.js 24 LTS with npm is required.")


def check_installer_config(config_path):
    """Validate settings without installing, resetting, or connecting to SQL/SMTP."""
    if os.geteuid() != 0:
        raise InstallationError("Run installer configuration checks as root.")
    if platform_id() not in {"debian", "ubuntu"}:
        raise InstallationError("The installer requires Debian or Ubuntu with systemd.")
    detected = run("nproc", capture_output=True, text=True).stdout.strip()
    meta = release_metadata()
    settings = load_install_settings_from_config(config_path, detected)
    if settings["hub_home"]:
        install_paths(settings["hub_home"]).check_home()
    validate_node_version(settings["node_dir"])
    print(f"Installer configuration valid for {meta['release_name']}.")
    if settings["reset_existing_install"] or settings["reset_existing_db"]:
        print("Warning: destructive reset requested by configuration; no reset was performed.")
    print("No installation performed. TLS trust, listener availability, SQL and SMTP require separate checks.")


def install(config_path=None, reset_install=False):
    interactive = config_path is None
    if os.geteuid() != 0 or (interactive and not sys.stdin.isatty()):
        raise InstallationError("Run the installer as root from an interactive terminal (or pass --config FILE).")
    if platform_id() not in {"debian", "ubuntu"}:
        raise InstallationError("The installer requires Debian or Ubuntu with systemd.")
    os.umask(0o077)

    detected = run("nproc", capture_output=True, text=True).stdout.strip()
    meta = release_metadata()
    print(f"Installing {meta['release_name']} (hub {meta['hub_version']}, WebAdmin {meta['webadmin_version']}).")

    config = parse_config_file(config_path) if config_path is not None else None
    auto_install = parse_bool(config.get("INSTALL_MISSING_PACKAGES", "true"), "INSTALL_MISSING_PACKAGES") if config is not None else None
    packages = missing_packages(auto_install=auto_install)
    if packages:
        run("apt-get", "update", umask=0o022)
        run("apt-get", "install", "-y", "--no-install-recommends", *packages, umask=0o022)

    if config_path is not None:
        settings = load_install_settings_from_config(config_path, detected, require_tls_inputs=False)
        reset_install = reset_install or settings["reset_existing_install"]
        node_dir = settings["node_dir"]
        jobs = settings["jobs"]
        web = settings["web"]
        hub = settings["hub"]
        hub_home = settings["hub_home"]
        hub_name = settings["hub_name"] or default_hub_name(hub.domain)
        db_host = settings["db_host"]
        db_port = settings["db_port"]
        local_db = settings["local_db"]
        db_socket = settings["db_socket"]
        database = settings["database"]
        reset_existing_db = settings["reset_existing_db"]
        import_existing_users = settings["import_existing_users"]
        hub_user = settings["hub_user"]
        root_user = settings["root_user"]
        webadmin_owner = settings["webadmin_owner"]
        admin_email = settings["admin_email"]
        hub_owner = settings["hub_owner"]
        hub_owner_cid = settings["hub_owner_cid"]
        smtp = settings["smtp"]
        credentials = settings["credentials"]
        credentials_output = settings["credentials_output"]
    else:
        node_dir = ask("Verified Node.js 24 LTS installation directory", lambda value:
                       value.startswith("/") and (Path(value) / "bin/node").is_file()
                       and (Path(value) / "bin/npm").is_file(), default_node_dir())
        node_dir = str(Path(node_dir).resolve())
        jobs = ask("Parallel CMake build jobs (positive integer, detected CPUs shown)", lambda value:
                   bool(re.fullmatch(r"[1-9][0-9]{0,8}", value)), detected)
        web = endpoint("WebAdmin", "7178")
        reuse = confirm("Use the WebAdmin domain and public IPv4 for the hub", default=True)
        adcs = endpoint("ADCS hub", "1512", web if reuse else None)
        hub_bind_ipv6 = ask("Hub bind IPv6 (auto, IPv6 address, or none)",
                            lambda value: value.lower() in {"auto", "wan", "none"}
                            or ipv6_bind_address(value) is not None,
                            "auto")
        adc_port = ask("ADC hub TCP port (or 'none' to disable)", valid_adc_port,
                       default_adc_port(web.port, adcs.port)).lower()
        hub = HubEndpoint(**asdict(adcs), adc_port=adc_port, bind_ipv6=resolve_bind_ipv6(hub_bind_ipv6))
        validate_listener_conflicts(web, hub)
        hub_name = ask("Public hub name", valid_hub_name, default_hub_name(hub.domain))
        hub_home = ask(
            f"Hub home directory (Enter for the recorded home or {default_hub_home(hub_name)})",
            lambda value: not value or valid_hub_home(value),
            "",
        ) or None
        db_host = ask("MariaDB host (127.0.0.1 for local or hostname/IPv4 for existing server)", lambda value:
                      re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}", value) is not None, "127.0.0.1")
        db_port = ask("MariaDB TCP port", port, "3306")
        local_db = db_host in {"127.0.0.1", "localhost"}
        if local_db:
            socket_answer = ask(
                "MariaDB Unix socket (or 'none' to connect via TCP host:port)",
                lambda value: value.lower() == "none"
                or re.fullmatch(r"/run/(?:[a-z0-9_-]+/)+[a-z0-9_.-]+\.sock", value) is not None,
                "/run/mysqld/mysqld.sock",
            )
            db_socket = "" if socket_answer.lower() == "none" else socket_answer
        else:
            db_socket = ""
        database = ask("Hub MariaDB database name (new or already created; lowercase letters, digits and underscores)",
                       lambda value: SQL_IDENTIFIER.fullmatch(value) and value not in RESERVED_DATABASES, "dc24h")
        reset_existing_db = confirm(
            f"If database '{database}' already exists with data, back it up, clear it completely and recreate all tables",
            default=False,
        )
        import_existing_users = confirm(
            "If existing dc24h users are found in that database, import them (accounts, passwords, emails, identities, bans) into the new tables",
            default=True,
        ) if reset_existing_db else False
        hub_user = ask("Hub MariaDB login (new or already created)", lambda value:
                       SQL_IDENTIFIER.fullmatch(value) and value not in RESERVED_USERS, "dc24h_hub")
        root_user = ask("MariaDB administrator login", lambda value:
                        SQL_IDENTIFIER.fullmatch(value) and value != hub_user, "root")
        webadmin_owner = ask("WebAdmin Owner login (1-64 characters: letters, digits, _, ., -)", lambda value:
                             ACCOUNT_LOGIN.fullmatch(value) is not None and value.lower() != "guest")
        admin_email = ask(f"WebAdmin Owner ({webadmin_owner}) email for login codes", lambda value:
                          len(value) <= 254 and ".." not in value and MAILBOX.fullmatch(value), "admin@dc24h.eu").lower()
        hub_owner = ask("Hub Owner login (first hub account, distinct from WebAdmin Owner)", lambda value:
                        ACCOUNT_LOGIN.fullmatch(value) is not None and value.lower() != "guest"
                        and value.lower() != webadmin_owner.lower())
        hub_owner_cid = ask(
            f"ADC client CID for Hub Owner {hub_owner} (39 characters ending in A/I/Q/Y, Enter to enroll later)",
            lambda value: not value or ADC_CID.fullmatch(value) is not None)
        smtp_ssl = confirm("Use direct SMTP SSL/TLS on port 465 (N for STARTTLS)", default=True)
        smtp = {
            "SMTP_HOST": ask(f"SMTP server for WebAdmin Owner ({webadmin_owner}) email codes", lambda value:
                             re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}", value) is not None),
            "SMTP_PORT": ask("SMTP port", port, "465" if smtp_ssl else "587"),
            "SMTP_USERNAME": ask("SMTP login", lambda value:
                                 re.fullmatch(r"[a-zA-Z0-9@._+%-]{1,254}", value) is not None, "admin@dc24h.eu"),
            "SMTP_STARTTLS": "false" if smtp_ssl else "true",
        }
        smtp_pw = password("Existing SMTP password", 12)
        root_pw = password("MariaDB administrator password (Enter for local socket authentication)")
        webadmin_pw = password(f"Initial WebAdmin Owner ({webadmin_owner}) password", 15, repeat=True)
        hub_owner_pw = password(f"Initial Hub Owner ({hub_owner}) password", 15, repeat=True)
        hub_db_pw = password("Hub MariaDB password", 20, repeat=True)
        credentials = {
            "webadmin_owner": webadmin_pw,
            "hub_owner": hub_owner_pw,
            "hub_db": hub_db_pw,
            "root": root_pw,
            "smtp": smtp_pw,
        }
        credentials_output = ask(
            "Optional .txt summary file for configured login details (Enter to skip)",
            lambda value: not value or valid_credentials_output_path(value),
            "",
        )

    validate_node_version(node_dir)
    validate_distinct_passwords(credentials)
    origin = "https://" + web.domain + (":" + web.port if web.port != "443" else "")
    smtp_mode = "SSL/TLS" if smtp["SMTP_STARTTLS"] == "false" else "STARTTLS"
    print(f"Release {meta['release_name']} (DB schema version: {meta['db_schema_version']})")
    print(f"WebAdmin {origin} ({web.public_ipv4}, bind {web.bind_ipv4}), Owner login {webadmin_owner}")
    hub_bind_summary = f"IPv4 {hub.public_ipv4}, bind {hub.bind_ipv4}"
    if hub.bind_ipv6 is not None:
        hub_bind_summary += f", IPv6 bind {hub.bind_ipv6}"
    print(f"ADCS hub adcs://{hub.domain}:{hub.port} ({hub_bind_summary}), Owner login {hub_owner}"
          + (" (ADC CID enrolled)" if hub_owner_cid else " (no hub CID enrolled yet)"))
    if hub.adc_port != "none":
        print(f"ADC hub adc://{hub.domain}:{hub.adc_port} ({hub_bind_summary}), guest access")
    print(f"Hub name: {hub_name}")
    print(f"Hub home directory: {hub_home or f'recorded location or {default_hub_home(hub_name)}'}")
    db_target = f"socket {db_socket}" if db_socket else f"{db_host}:{db_port}"
    print(f"Hub database {database} ({db_target}), login {hub_user}, build jobs {jobs}.")
    print(f"SMTP {smtp['SMTP_HOST']}:{smtp['SMTP_PORT']} ({smtp_mode})"
          + (f", summary file {credentials_output}." if credentials_output else "."))
    print("The installer builds the hub and npm packages, prepares MariaDB and records installed release/file metadata in SQL.")
    if interactive and not confirm("Proceed with installation"):
        print("Installation cancelled.")
        return

    plan = {"webadmin": asdict(web), "hub": asdict(hub),
            "webadmin_owner": webadmin_owner, "hub_owner": hub_owner,
            "database": database, "hub_user": hub_user,
            "db_host": db_host, "db_port": db_port, "socket": db_socket}
    with open("/run/dc24h-install.lock", "a", opener=lambda path, flags:
              os.open(path, flags | os.O_NOFOLLOW, 0o600)) as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if hub_home is None:
            if os.path.lexists(CONFIG):
                directory(CONFIG, 0o700)
            saved = None if reset_install else read_owned(INSTALL_RECORD)
            hub_home = json.loads(saved)["plan"].get("hub_home") if saved else default_hub_home(hub_name)
        paths = install_paths(hub_home)
        paths.check_home()
        if hub_home:
            plan["hub_home"] = hub_home
        check_install_endpoints(web, hub, install_paths() if reset_install else paths)
        record = installation_record(plan, reset_install=reset_install)
        web, hub = configure_certificates(web, hub, paths)
        if local_db or db_socket:
            run("systemctl", "start", "mariadb.service")
        create_hub_user(paths)
        with tempfile.TemporaryDirectory(prefix="dc24h-build-", dir="/var/tmp") as build:
            manifest_path = Path(build) / "installed-files.json"
            run("cmake", "-S", str(SOURCE), "-B", build, "-DCMAKE_BUILD_TYPE=Release", "-DBUILD_TESTING=OFF")
            run("cmake", "--build", build, "--parallel", jobs, "--target", *programs_for_release(SOURCE))
            run(sys.executable, str(SOURCE / "scripts/stage4_install.py"),
                "--manifest-out", str(manifest_path),
                *(("--hub-home", hub_home) if hub_home else ()),
                node_dir, build, web.port, web.domain, web.bind_ipv4,
                web.fullchain, web.private_key, umask=0o022)
            manifest_entries = json.loads(manifest_path.read_text(encoding="utf-8"))
        prepare_hub_state(record, credentials["hub_db"])
        backup_info, exported_users = prepare_existing_database(
            record, db_host, db_port, db_socket, database, root_user, credentials["root"],
            reset_existing_db, import_existing_users, interactive=interactive,
        )
        update_hub_db_password = bool(reset_install or reset_existing_db)
        bootstrap(record, web, database, hub_user, root_user, db_host, db_port, db_socket,
                  webadmin_owner, admin_email, hub_owner, credentials, smtp, hub_owner_cid,
                  update_hub_db_password=update_hub_db_password)
        if exported_users is not None:
            imported = db_operation(
                "--import-users", db_host, db_port, db_socket, database, root_user, credentials["root"],
                {"users": exported_users},
            )
            print(f"Imported existing users into '{database}': "
                  f"{imported['imported_accounts']} accounts ({imported['skipped_accounts']} skipped), "
                  f"{imported['imported_credentials']} credentials, "
                  f"{imported['imported_emails']} emails, "
                  f"{imported['imported_identities']} hub identities, "
                  f"{imported['imported_bans']} bans.")
            if imported["imported_identities"] > 0:
                print("Note: imported hub identities keep their nick/CID bindings; re-enroll their ADC passwords under the new hub key.")
        install_hub(hub, database, hub_user, db_host, db_port, db_socket, hub_home=hub_home, hub_name=hub_name)
        saved_creds = write_credentials_file(
            credentials_output, meta, web, hub, db_host, db_port, db_socket, database, hub_user,
            webadmin_owner, admin_email, hub_owner, hub_owner_cid, credentials, smtp,
        ) if credentials_output else None
        if saved_creds:
            manifest_entries.append({"component": "config", "installed_path": saved_creds,
                                     "source_path": "generated:credentials-summary", "is_secret": True})
        summary = record_inventory(record, db_host, db_port, db_socket, database, root_user,
                                   credentials["root"], manifest_entries)
    if backup_info is not None:
        print(f"Pre-install database backup preserved at {backup_info['path']}.")
    if saved_creds is not None:
        print(f"Credentials summary saved to {saved_creds} (mode 0600, root:root).")
    print(f"Recorded {summary['release_name']} ({summary['files_recorded']} files, schema {summary['db_schema_version']}) in MariaDB.")
    print("Installation prepared. Review DNS, routing, SMTP and the service activation steps in doc/us/INSTALLATION.md.")


def platform_id():
    return next((line.removeprefix("ID=").strip('"') for line in Path("/etc/os-release").read_text().splitlines()
                 if line.startswith("ID=")), "")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--config",
        metavar="FILE",
        help="Install non-interactively using a KEY=value config file (see config/install-dc24h.conf.example).",
    )
    parser.add_argument(
        "--reset-install",
        action="store_true",
        help="Discard leftover inactive files and /etc/dc24h/installer.json from an aborted previous installation before installing.",
    )
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--terminal", action="store_true", help="Use the terminal-only interactive installer")
    modes.add_argument("--check-config", action="store_true", help="Validate --config FILE without installing or resetting")
    modes.add_argument("--upgrade-plan", action="store_true", help="Inspect existing release and file plan")
    modes.add_argument("--upgrade-prepare", action="store_true", help="Back up and rehearse a clean database on isolated MariaDB")
    modes.add_argument("--upgrade", action="store_true", help="Apply a qualified offline upgrade")
    parser.add_argument("--upgrade-scratch-socket", help="Empty isolated local MariaDB socket")
    parser.add_argument("--confirm-upgrade", action="store_true", help="Authorize offline upgrade after recovery rehearsal")
    parser.add_argument("--allow-legacy-inventory", action="store_true", help="Acknowledge the old lockfile-only npm inventory")
    parser.add_argument("--release-source", action="append", default=[], metavar="DIRECTORY",
                        help="Additional trusted checkout to offer in the browser upgrade menu")
    parser.add_argument("--setup-port", metavar="PORT", help="Port for the temporary Apache installer")
    args = parser.parse_args()
    if (args.release_source or args.setup_port) and (args.config or args.reset_install or any(
            (args.terminal, args.check_config, args.upgrade_plan, args.upgrade_prepare, args.upgrade))):
        parser.error("--release-source and --setup-port are for the browser installer")
    if args.setup_port and not listener_port(args.setup_port):
        parser.error("Invalid --setup-port")
    try:
        if args.check_config:
            if not args.config or args.reset_install or args.upgrade_scratch_socket or args.confirm_upgrade or args.allow_legacy_inventory:
                parser.error("--check-config requires --config FILE and no reset/upgrade options")
            check_installer_config(args.config)
        elif args.upgrade_plan or args.upgrade_prepare or args.upgrade:
            from dc24h_upgrade import run_upgrade
            run_upgrade(sys.modules[__name__], args)
        else:
            if args.upgrade_scratch_socket or args.confirm_upgrade or args.allow_legacy_inventory:
                parser.error("Upgrade options require an upgrade mode")
            if args.config or args.terminal or args.reset_install:
                install(config_path=args.config, reset_install=args.reset_install)
            else:
                from dc24h_web_install import run_web_install
                run_web_install(sys.modules[__name__], args.release_source, args.setup_port)
    except (EOFError, KeyboardInterrupt, getpass.GetPassWarning):
        print("\nInstallation interrupted.", file=sys.stderr)
        return 1
    except BlockingIOError:
        print("Another dc24h installer is running.", file=sys.stderr)
        return 1
    except subprocess.CalledProcessError as error:
        print(f"Installation failed while running {Path(error.cmd[0]).name} (exit {error.returncode}).", file=sys.stderr)
        return 1
    except (InstallationError, OSError, ValueError, KeyError) as error:
        print(f"Installation failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
