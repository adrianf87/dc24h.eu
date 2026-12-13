"""Root-side setup for the temporary Apache installer and selected release."""

import base64
import fcntl
import grp
import hashlib
import json
import os
import re
import secrets
import socket
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager, ExitStack
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Optional

import dc24h_upgrade as recovery
from dc24h_certificates import LIVE as CERTBOT_LIVE, CertificateError, lineage_path
from dc24h_home import (
    DEFAULT_HUB_NAME, HOME_BASE, MAX_HUB_NAME_BYTES, default_hub_home,
    default_hub_name, install_paths, valid_hub_home, valid_hub_name,
)
from dc24h_service import MANAGED_UNITS, programs_for_release, units_for_release, webadmin_ready
from dc24h_web_setup import SetupServer
from dc24h_web_upgrade import DatabaseSettings, SchemaDatabase, approved_checkout, backup_database, release_for
from stage4_install import planned_manifest


HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}")
FILE_PATH = re.compile(r"/[A-Za-z0-9._/-]+")
APACHE_SETUP_SITE = "dc24h-web-install"
SETUP_SITE_HEADER = "# Temporary dc24h browser installer\n"


@dataclass(frozen=True)
class Certificate:
    chain: str
    key: str
    public_trust: bool


@dataclass(frozen=True)
class WebSettings:
    scheme: str
    domain: str
    port: str
    bind: str
    certificate_mode: str
    certificate: Optional[Certificate]
    node_dir: str
    jobs: str


@dataclass(frozen=True)
class SetupForm:
    action: str
    database_mode: str
    release: str
    target: DatabaseSettings
    source: Optional[DatabaseSettings]
    web_domain: str
    hub_domain: str
    hub_name: str
    hub_home: Optional[str]
    web_certificate_mode: str
    hub_certificate_mode: str
    web_certificate_directory: str
    hub_certificate_directory: str
    web_owner: str
    previous_hub_owner: Optional[str]
    owner_email: str
    owner_password: str = field(repr=False)
    smtp_password: str = field(repr=False)
    smtp: dict

    @property
    def preserve_accounts(self):
        return self.action == "upgrade" and self.database_mode != "fresh"


def existing_database(i, values, prefix=""):
    def read(key, predicate):
        value = values.get(prefix + key, "")
        recovery.require(predicate(value), "Nieprawidłowe pole bazy danych " + prefix + key)
        return value

    return DatabaseSettings(
        read("db_name", lambda v: i.SQL_IDENTIFIER.fullmatch(v) and v not in i.RESERVED_DATABASES),
        read("db_host", HOST.fullmatch),
        read("db_port", i.port),
        read("db_user", lambda v: i.SQL_IDENTIFIER.fullmatch(v) and v not in i.RESERVED_USERS),
        read("db_password", lambda v: bool(v) and i.validate_password_value(v)),
        read("db_socket", lambda v: not v or re.fullmatch(r"/run/(?:[A-Za-z0-9_-]+/)+[A-Za-z0-9_.-]+\.sock", v)) or None,
    )


def form_settings(i, web, installed, releases, values):
    recovery.require(isinstance(values, dict) and len(values) <= 35 and all(
        isinstance(value, str) and len(value) <= 1024 for value in values.values()), "Nieprawidłowy formularz")

    def pick(key, choices):
        value = values.get(key, "")
        recovery.require(value in choices, "Wybierz prawidłową opcję " + key)
        return value

    def domain(key):
        value = values.get(key, "").strip().lower()
        recovery.require(i.dns_name(value), "Wpisz prawidłową domenę")
        return value

    def account(key):
        value = values.get(key, "")
        recovery.require(i.ACCOUNT_LOGIN.fullmatch(value) and value.lower() != "guest", "Wpisz prawidłowy login")
        return value

    def password(key, minimum, label):
        value = values.get(key, "")
        recovery.require(i.validate_password_value(value, minimum),
                         f"Hasło {label} musi mieć co najmniej {minimum} znaków i osiem różnych znaków")
        return value

    def mailbox(value):
        return len(value) <= 254 and ".." not in value and i.MAILBOX.fullmatch(value)

    def smtp_settings():
        smtp_password = password("smtp_password", 12, "SMTP")
        smtp_host = values.get("smtp_host", "")
        smtp_user = values.get("smtp_user", "").strip()
        smtp_port = values.get("smtp_port", "")
        smtp_starttls = pick("smtp_starttls", {"true", "false"})
        recovery.require(HOST.fullmatch(smtp_host) and i.port(smtp_port) and
                         re.fullmatch(r"[a-zA-Z0-9@._+%-]{1,254}", smtp_user), "Sprawdź dane serwera SMTP")
        mail_from = values.get("smtp_from", "").strip() or smtp_user
        recovery.require(mailbox(mail_from),
                         "Podaj adres nadawcy SMTP, jeżeli login SMTP nie jest adresem e-mail")
        return smtp_password, {"SMTP_HOST": smtp_host, "SMTP_USERNAME": smtp_user, "SMTP_FROM": mail_from,
                               "SMTP_PORT": smtp_port, "SMTP_STARTTLS": smtp_starttls}

    action = pick("action", {"new", "upgrade"})
    target = existing_database(i, values)
    source = None
    database_mode = "fresh"
    if action == "upgrade":
        recovery.require(installed, "Aktualizacja wymaga instalacji zapisanej na tym serwerze")
        release = pick("release", releases)
        database_mode = pick("database_mode", {"same", "copy", "fresh"})
        source = target if database_mode == "same" else existing_database(i, values, "old_")
        recovery.require(source.name == installed["plan"]["database"], "Wskaż bazę starej instalacji")
    else:
        release = next(iter(releases))

    domain_mode = pick("domain_mode", {"keep", "shared", "split"})
    if domain_mode == "keep":
        if action == "upgrade":
            web_domain = installed["plan"]["webadmin"]["domain"]
            hub_domain = installed["plan"]["hub"]["domain"]
        else:
            web_domain = hub_domain = web.domain
    else:
        web_domain = domain("web_domain")
        hub_domain = web_domain if domain_mode == "shared" else domain("hub_domain")
    requested_home = values.get("hub_home", "").strip()
    hub_name = DEFAULT_HUB_NAME
    if action == "upgrade":
        hub_home = installed["plan"].get("hub_home")
        recovery.require(not requested_home or requested_home == hub_home,
                         "Aktualizacja używa katalogu zapisanego podczas instalacji")
        recovery.require(not hub_home or (releases[release].source / "scripts/dc24h_home.py").is_file(),
                         "Wybrana wersja nie obsługuje zapisanego katalogu domowego huba")
    else:
        hub_name = values.get("hub_name", "") or default_hub_name(hub_domain)
        recovery.require(valid_hub_name(hub_name),
                         f"Podaj nazwę huba w UTF-8 o długości do {MAX_HUB_NAME_BYTES} bajtów")
        hub_home = requested_home or default_hub_home(hub_name)
        recovery.require(valid_hub_home(hub_home), "Podaj bezwzględną ścieżkę do katalogu domowego huba")
    web_certificate_directory = values.get("web_cert_dir", "").strip()
    hub_certificate_directory = values.get("hub_cert_dir", "").strip()
    modes = tuple(values.get(key, "auto") for key in ("web_cert_mode", "hub_cert_mode"))
    recovery.require(all(mode in {"auto", "custom", "letsencrypt"} for mode in modes),
                     "Wybierz prawidłowe źródło certyfikatu")
    for path in (web_certificate_directory, hub_certificate_directory):
        recovery.require(not path or FILE_PATH.fullmatch(path) and ".." not in Path(path).parts,
                         "Katalog certyfikatu musi mieć ścieżkę bezwzględną")

    if action == "upgrade" and database_mode != "fresh":
        web_owner, hub_owner = (installed["plan"][key] for key in ("webadmin_owner", "hub_owner"))
        mode = values.get("smtp_mode", "keep")
        recovery.require(mode in {"keep", "replace"}, "Wybierz prawidłowy tryb SMTP")
        smtp_password, smtp = "", {}
        if mode == "replace":
            # Older reviewed checkouts do not implement independent SMTP replacement.
            bootstrap_source = releases[release].source / "webadmin/server/stage4-bootstrap-config.ts"
            recovery.require('"SMTP_REPLACE"' in bootstrap_source.read_text(encoding="utf-8"),
                             "Wybrana wersja nie obsługuje zmiany SMTP podczas aktualizacji")
            smtp_password, smtp = smtp_settings()
            recovery.require(smtp_password != target.password and smtp_password != source.password,
                             "Użyj różnych haseł SMTP i MariaDB")
        return SetupForm(action, database_mode, release, target, source, web_domain, hub_domain, hub_name, hub_home, *modes,
                         web_certificate_directory, hub_certificate_directory, web_owner, hub_owner, "", "", smtp_password, smtp)

    recovery.require(not any(key in values for key in ("shared_owner", "hub_owner", "hub_password", "owner_cid")),
                     "Użyj aktualnego formularza z jednym kontem Ownera")
    web_owner = account("web_owner")
    owner_password = password("web_password", 15, "Ownera")
    owner_email = values.get("owner_email", "").lower()
    recovery.require(mailbox(owner_email), "Wpisz poprawny adres e-mail Ownera")
    smtp_password, smtp = smtp_settings()
    distinct = [owner_password, smtp_password, target.password]
    recovery.require(len(set(distinct)) == len(distinct), "Użyj różnych haseł dla Ownera, SMTP i MariaDB")
    return SetupForm(action, database_mode, release, target, source, web_domain, hub_domain, hub_name, hub_home, *modes,
                     web_certificate_directory, hub_certificate_directory, web_owner, None,
                     owner_email, owner_password, smtp_password, smtp)


def check_packages(i):
    packages = (*i.PACKAGE_GROUPS["Apache2"], *i.PACKAGE_GROUPS["MariaDB"])
    missing = []
    for package in packages:
        status = subprocess.run(["dpkg-query", "-W", "-f=${db:Status-Status}", package],
                                env=i.COMMAND_ENV, capture_output=True, text=True)
        if status.returncode or status.stdout != "installed":
            missing.append(package)
    recovery.require(not missing, "Brak wymaganych pakietów (" + ", ".join(missing) + ")")


def check_certificate(i, certificate, domain):
    options = {"capture_output": True}
    try:
        san = i.run("openssl", "x509", "-in", certificate.chain, "-noout", "-ext", "subjectAltName", **options)
        cert_key = i.run("openssl", "x509", "-in", certificate.chain, "-noout", "-pubkey", **options)
        private_key = i.run("openssl", "pkey", "-in", certificate.key, "-passin", "pass:", "-pubout", **options)
        trust = [] if certificate.public_trust else ["-partial_chain", "-trusted", certificate.chain]
        i.run("openssl", "verify", "-purpose", "sslserver", "-verify_hostname", domain,
              *trust, "-untrusted", certificate.chain, certificate.chain, **options)
    except subprocess.CalledProcessError:
        raise i.InstallationError("Nie można użyć certyfikatu i klucza dla domeny " + domain) from None
    exact_names = re.findall(rb"DNS:([^,\s]+)", san.stdout)
    recovery.require(domain.encode("ascii") in {name.lower() for name in exact_names} and
                     cert_key.stdout == private_key.stdout,
                     "Certyfikat musi zawierać domenę w DNS SAN i pasować do klucza")
    return certificate


def certificate_from(i, directory, domain, mode):
    recovery.require(FILE_PATH.fullmatch(directory) and ".." not in Path(directory).parts,
                     "Podaj katalog certyfikatu jako ścieżkę bezwzględną")
    path = Path(directory)
    if mode == "letsencrypt":
        try:
            path = lineage_path(directory)
        except CertificateError:
            raise i.InstallationError("Wybierz katalog Certbota w /etc/letsencrypt/live") from None
    chain = path / "fullchain.pem"
    if mode == "custom" and not chain.is_file():
        chain = path / "cert.pem"
    key = path / "privkey.pem"
    recovery.require(chain.is_file() and key.is_file(),
                     "W katalogu musi być certyfikat PEM i privkey.pem")
    return check_certificate(i, Certificate(str(chain), str(key), mode == "letsencrypt"), domain)


def terminal_settings(i):
    scheme = {"1": "http", "2": "https"}[i.ask("Protokół WebAdmin\n1. HTTP\n2. HTTPS", {"1", "2"}.__contains__)]
    certificate_mode = ""
    if scheme == "https":
        kind = i.ask("Certyfikat\n1. Własny (w tym self-signed)\n2. Let's Encrypt", {"1", "2"}.__contains__)
        certificate_mode = "custom" if kind == "1" else "letsencrypt"
    domain = i.ask("Domena WebAdmin", i.dns_name).lower()
    certificate = None
    if certificate_mode:
        default = f"/etc/letsencrypt/live/{domain}" if certificate_mode == "letsencrypt" else None
        directory = i.ask("Katalog certyfikatu i klucza", lambda value: FILE_PATH.fullmatch(value), default)
        certificate = certificate_from(i, directory, domain, certificate_mode)
    public_port = i.ask("Port WebAdmin", lambda value: i.listener_port(value) and
                        value != ("80" if scheme == "https" else "443"), "443" if scheme == "https" else "80")
    node_dir = i.default_node_dir()
    if not (Path(node_dir) / "bin/node").is_file() or not (Path(node_dir) / "bin/npm").is_file():
        node_dir = i.ask("Katalog Node.js 24 LTS z npm", lambda value: value.startswith("/") and
                         (Path(value) / "bin/node").is_file() and (Path(value) / "bin/npm").is_file())
    i.validate_node_version(node_dir)
    jobs = i.run("nproc", capture_output=True, text=True).stdout.strip()
    recovery.require(re.fullmatch(r"[1-9]\d*", jobs), "Nie można ustalić liczby procesorów do kompilacji")
    return WebSettings(scheme, domain, public_port, i.detect_wan_ipv4(), certificate_mode, certificate, node_dir, jobs)


def origin(scheme, domain, port):
    suffix = "" if port == ("443" if scheme == "https" else "80") else ":" + port
    return f"{scheme}://{domain}{suffix}"


def endpoint_settings(i, web, form, installed, source=None):
    old_plan = installed["plan"] if form.action == "upgrade" else {}
    paths = install_paths(form.hub_home)

    def requested(directory, domain, mode):
        if mode == "letsencrypt":
            return certificate_from(i, directory or str(CERTBOT_LIVE / domain), domain, mode)
        if mode == "custom":
            recovery.require(directory, "Podaj katalog własnego certyfikatu i klucza TLS")
            return certificate_from(i, directory, domain, mode)
        if directory:
            inferred = "letsencrypt" if Path(directory).parent == CERTBOT_LIVE else "custom"
            return certificate_from(i, directory, domain, inferred)
        return None

    def current(target, domain):
        stored = i.current_certificate(paths, target, domain) if old_plan else None
        return check_certificate(i, Certificate(*stored), domain) if stored else None

    old_web = old_plan.get("webadmin", {})
    web_certificate = None
    if web.scheme == "https":
        web_certificate = requested(form.web_certificate_directory, form.web_domain, form.web_certificate_mode)
        if web_certificate is None:
            web_certificate = current("webadmin", form.web_domain)
        if web_certificate is None:
            if form.web_domain == web.domain:
                web_certificate = web.certificate
            elif old_web.get("domain") == form.web_domain and old_web.get("fullchain") and old_web.get("private_key"):
                chain, key = old_web["fullchain"], old_web["private_key"]
                web_certificate = check_certificate(i, Certificate(chain, key, Path(chain).parent.parent == CERTBOT_LIVE),
                                                    form.web_domain)
            elif web.certificate_mode == "letsencrypt":
                web_certificate = certificate_from(i, str(CERTBOT_LIVE / form.web_domain), form.web_domain, "letsencrypt")
            else:
                web_certificate = check_certificate(i, web.certificate, form.web_domain)
    web_endpoint = i.Endpoint(form.web_domain, web.bind, web.bind, web.port,
                              web_certificate.chain if web_certificate else "",
                              web_certificate.key if web_certificate else "")
    old_hub = old_plan.get("hub", {})
    adcs_port = old_hub.get("port", "1512")
    adc_port = old_hub.get("adc_port", i.default_adc_port(web.port, adcs_port))
    hub_certificate = requested(form.hub_certificate_directory, form.hub_domain, form.hub_certificate_mode)
    if hub_certificate is None:
        hub_certificate = current("hub", form.hub_domain)
    if hub_certificate is None:
        if form.hub_domain == form.web_domain and web_certificate:
            hub_certificate = web_certificate
        elif old_hub.get("domain") == form.hub_domain:
            old_certificate = Certificate(old_hub["fullchain"], old_hub["private_key"],
                                          old_hub.get("public_trust", True))
            hub_certificate = check_certificate(i, old_certificate, form.hub_domain)
        elif (CERTBOT_LIVE / form.hub_domain / "fullchain.pem").is_file():
            hub_certificate = certificate_from(i, str(CERTBOT_LIVE / form.hub_domain), form.hub_domain, "letsencrypt")

    # ADCS uses its own TLS material even when WebAdmin is served over HTTP.
    generated = hub_certificate is None
    if generated:
        store = i.certificate_store(paths, source)
        tls = paths.ssl / "hub/staged" if store else paths.hub / "tls"
        hub_certificate = Certificate(str(tls / "fullchain.pem"), str(tls / "privkey.pem"), False)
    hub = i.HubEndpoint(form.hub_domain, web.bind, web.bind, adcs_port, hub_certificate.chain,
                        hub_certificate.key, adc_port, i.resolve_bind_ipv6("auto"))
    i.validate_listener_conflicts(web_endpoint, hub)
    return web_endpoint, hub, hub_certificate, generated


def generate_hub_certificate(i, hub, certificate):
    directory = Path(certificate.chain).parent
    i.directory(directory, 0o700)
    with tempfile.TemporaryDirectory(prefix="dc24h-adcs-tls-") as staged:
        cert, key = Path(staged) / "fullchain.pem", Path(staged) / "privkey.pem"
        i.run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "365",
              "-subj", "/CN=" + hub.domain, "-addext", "subjectAltName=DNS:" + hub.domain,
              "-addext", "basicConstraints=critical,CA:FALSE", "-addext", "extendedKeyUsage=serverAuth",
              "-out", str(cert), "-keyout", str(key), capture_output=True)
        check_certificate(i, Certificate(str(cert), str(key), False), hub.domain)
        i.publish(Path(certificate.chain), cert.read_bytes(), 0o644, replace=True)
        i.publish(Path(certificate.key), key.read_bytes(), replace=True)


@contextmanager
def install_lock():
    with open("/run/dc24h-install.lock", "a", opener=lambda path, flags:
              os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)) as lock:
        info = os.fstat(lock.fileno())
        recovery.require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and
                         stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1, "Nieprawidłowa blokada instalatora")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def configure_apache(i):
    i.run("apache2ctl", "configtest")
    i.run("systemctl", "reload-or-restart", "apache2.service")


def setup_apache_config(web, socket_path, port):
    authority = re.escape(f"{web.domain}:{port}")
    tls = ""
    if web.certificate:
        tls = ("    SSLEngine On\n"
               f'    SSLCertificateFile "{web.certificate.chain}"\n'
               f'    SSLCertificateKeyFile "{web.certificate.key}"\n'
               "    SSLProtocol -all +TLSv1.2 +TLSv1.3\n")
    return f"""{SETUP_SITE_HEADER}Listen {web.bind}:{port} {web.scheme}
<VirtualHost {web.bind}:{port}>
    ServerName {web.domain}
{tls}    ProxyRequests Off
    ProxyAddHeaders Off
    TraceEnable Off
    RewriteEngine On
    RewriteCond %{{HTTP_HOST}} !^{authority}$ [NC]
    RewriteRule ^ - [F,END]
    LimitRequestBody 16384
    ProxyTimeout 8
    ProxyPass "/" "unix:{socket_path}|http://localhost/" retry=0
</VirtualHost>
"""


def clear_expired_setup(i, path, link):
    previous = i.read_owned(path, 0o644)
    enabled = os.path.lexists(link)
    if previous is None and not enabled:
        return False
    pattern = rb'ProxyPass "/" "unix:(/run/dc24h-setup-[a-zA-Z0-9_-]+/setup\.sock)\|http://localhost/"'
    match = re.search(pattern, previous or b"")
    recovery.require(previous and previous.startswith(SETUP_SITE_HEADER.encode()) and match,
                     "Istniejąca konfiguracja portalu Apache wymaga sprawdzenia")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
        probe.settimeout(0.5)
        try:
            probe.connect(os.fsdecode(match[1]))
        except (ConnectionRefusedError, FileNotFoundError):
            pass
        else:
            raise recovery.UpgradeError("Kreator Apache już działa")
    if enabled:
        recovery.require(link.is_symlink() and link.resolve() == path,
                         "Nieoczekiwane dowiązanie konfiguracji Apache")
        i.run("a2dissite", APACHE_SETUP_SITE)
    path.unlink()
    return enabled


def reserve_setup_port(web, requested):
    recovery.require(not requested or requested != web.port, "Port kreatora musi być inny niż port WebAdmin")
    for _ in range(8):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind((web.bind, int(requested or 0)))
            port = str(probe.getsockname()[1])
        if port != web.port:
            return port
    raise recovery.UpgradeError("Nie można wybrać wolnego portu kreatora")


@contextmanager
def publish_setup_site(i, web, socket_path, requested_port):
    path = i.APACHE_SITE.parent / (APACHE_SETUP_SITE + ".conf")
    link = i.APACHE_ENABLED.parent / path.name
    if clear_expired_setup(i, path, link):
        configure_apache(i)
    setup_port = reserve_setup_port(web, requested_port)
    content = setup_apache_config(web, socket_path, setup_port).encode()
    modules = ["proxy", "proxy_http", "rewrite", "headers"] + (["ssl"] if web.scheme == "https" else [])
    with open(path, "xb") as file:
        file.write(content)
        os.fchmod(file.fileno(), 0o644)
    try:
        i.run("a2enmod", *modules)
        i.run("a2ensite", APACHE_SETUP_SITE)
        configure_apache(i)
        yield origin(web.scheme, web.domain, setup_port)
    finally:
        try:
            if os.path.lexists(link):
                i.run("a2dissite", APACHE_SETUP_SITE)
        finally:
            path.unlink(missing_ok=True)
            configure_apache(i)


def plan_for(web, hub, certificate, scheme, form):
    database = form.target
    return {
        "webadmin": {**asdict(web), "scheme": scheme},
        "hub": {**asdict(hub), "public_trust": certificate.public_trust},
        **({"hub_home": form.hub_home} if form.hub_home else {}),
        "webadmin_owner": form.web_owner,
        "hub_owner": form.previous_hub_owner if form.preserve_accounts else form.web_owner,
        "database": database.name, "hub_user": database.user,
        "db_host": database.host, "db_port": database.port, "socket": database.socket or "",
    }


def check_bindings(i, web, hub, scheme):
    assigned = set(i.assigned_ipv4_addresses())
    recovery.require(web.bind_ipv4 in assigned and hub.bind_ipv4 in assigned,
                     "Adres IPv4 instalacji nie należy do hosta")
    if hub.bind_ipv6 and hub.bind_ipv6 != "::":
        recovery.require(hub.bind_ipv6 in i.assigned_ipv6_addresses(), "Adres IPv6 huba nie należy do hosta")
    if web.port != ("443" if scheme == "https" else "80"):
        i.verify_tcp_listener("WebAdmin", web.bind_ipv4, web.port)
    for address in hub.bind_addresses():
        for protocol, port in hub.listener_ports():
            i.verify_tcp_listener(protocol, address, port)


def previous_services(i, units):
    units_state = {}
    for unit in units:
        state = i.run("systemctl", "show", "--property=ActiveState,UnitFileState", unit,
                      capture_output=True, text=True).stdout.splitlines()
        units_state[unit] = ("ActiveState=active" in state, "UnitFileState=enabled" in state)
    return os.path.lexists(i.APACHE_ENABLED), units_state


def disable_site(i):
    if os.path.lexists(i.APACHE_ENABLED):
        i.run("a2dissite", i.APACHE_SITE.stem)
        configure_apache(i)


def stop_services(i, units, states):
    active = [unit for unit in units if states[unit][0]]
    if active:
        i.run("systemctl", "stop", *active)


def restart_previous(i, previous):
    if previous[0]:
        i.run("a2ensite", i.APACHE_SITE.stem)
        configure_apache(i)
    active = [unit for unit, (running, _enabled) in previous[1].items() if running]
    if active:
        i.run("systemctl", "start", *active)
    enabled = [unit for unit, (_running, enabled) in previous[1].items() if enabled]
    if enabled:
        i.run("systemctl", "enable", *enabled)


def checked_upgrade_files(i, release, node, inventory):
    indexed = {entry["installed_path"]: entry for entry in inventory}
    recovery.require(len(indexed) == len(inventory), "Powtórzona ścieżka w inwentarzu")
    planned = planned_manifest(release.source, Path(node) / "bin/node")
    paths = {entry["installed_path"] for entry in planned} | {str(i.SYSTEMD_DIR / units_for_release(release.source)[0])}
    for path in paths | set(recovery.UNITS):
        recovery.check_publish_path(path)
        if os.path.lexists(path):
            recovery.require(path in indexed, "Plik spoza inwentarza instalacji: " + path)
            recovery.verify_managed_file(indexed[path])
    recovery.validate_npm_tree(inventory, allow_legacy=True)
    retire = recovery.safe_retire_candidates(inventory, paths)
    for entry in retire:
        if os.path.lexists(entry["installed_path"]):
            recovery.verify_managed_file(entry)
    return indexed, retire


def build_release(i, release, web, build):
    i.run("cmake", "-S", str(release.source), "-B", str(build), "-DCMAKE_BUILD_TYPE=Release", "-DBUILD_TESTING=OFF")
    i.run("cmake", "--build", str(build), "--parallel", web.jobs,
          "--target", *programs_for_release(release.source))


def publish_release(i, release, web, endpoint, build, paths):
    manifest_path = build / "installed-files.json"
    i.run(sys.executable, str(release.source / "scripts/stage4_install.py"),
          "--manifest-out", str(manifest_path), "--scheme", web.scheme,
          *(("--hub-home", str(paths.home)) if paths.home else ()),
          web.node_dir, str(build), endpoint.port, endpoint.domain, endpoint.bind_ipv4,
          endpoint.fullchain, endpoint.private_key, umask=0o022)
    return json.loads(manifest_path.read_text(encoding="utf-8"))


def wait_for_webadmin():
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if webadmin_ready():
            return
        time.sleep(0.5)
    raise recovery.UpgradeError("WebAdmin nie zgłosił gotowości na porcie lokalnym")


def verify_smtp_delivery(i, smtp, hub_home=None):
    # Test the installed envelope sender with the actual credentials and UID.
    # Do not expose SMTP replies, account secrets, or message bodies in setup logs.
    sender = smtp["SMTP_FROM"]
    message = (f"From: {sender}\nTo: {sender}\nSubject: dc24h.eu SMTP setup test\n\n"
               "SMTP submission test from the dc24h.eu installer.\n").encode("ascii")
    try:
        mail_config = install_paths(hub_home).web_mail / ".msmtprc"
        i.run("runuser", "-u", "dc24h-webadmin", "--", "/usr/bin/msmtp", f"--file={mail_config}", "-t",
              input=message, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
    except (OSError, subprocess.SubprocessError) as error:
        raise recovery.UpgradeError(
            "Test SMTP nie powiódł się. Sprawdź login, hasło, TLS i uprawnienia nadawcy SMTP.") from None


def activate(i, units):
    i.run("systemctl", "start", *units)
    wait_for_webadmin()
    for unit in units:
        i.run("systemctl", "is-active", "--quiet", unit)
    i.run("a2ensite", i.APACHE_SITE.stem)
    configure_apache(i)
    i.run("systemctl", "enable", *units)


def get_result(i, web, hub, certificate, scheme):
    adcs = f"adcs://{hub.domain}:{hub.port}"
    if not certificate.public_trust:
        leaf = i.run("openssl", "x509", "-in", certificate.chain, "-outform", "DER", capture_output=True).stdout
        pin = base64.b32encode(hashlib.sha256(leaf).digest()).decode("ascii").rstrip("=")
        adcs += "/?kp=SHA256/" + pin
    return {"state": "done", "message": "Instalacja zakończona", "webadmin": origin(scheme, web.domain, web.port),
            "adcs": adcs, "adc": None if hub.adc_port == "none" else f"adc://{hub.domain}:{hub.adc_port}"}


def deploy(i, server, web, form, release, installed, temporary):
    paths = install_paths(form.hub_home)
    paths.check_home()
    web_endpoint, hub, certificate, generate = endpoint_settings(i, web, form, installed, release.source)
    plan = plan_for(web_endpoint, hub, certificate, web.scheme, form)
    if any(database and (database.socket or database.host in {"localhost", "127.0.0.1"})
           for database in (form.target, form.source)):
        i.run("systemctl", "start", "mariadb.service")
    target = SchemaDatabase(i, form.target, temporary, "target.cnf")
    old = None
    source_inventory = None
    if form.action == "upgrade":
        old = target if form.database_mode == "same" else SchemaDatabase(i, form.source, temporary, "source.cnf")
        previous_release = old.installed_release(installed["id"])
        release.accepts(previous_release)
        source_inventory = old.inventory(previous_release)
    if form.database_mode != "same":
        target.require_empty()
    build = temporary / "build"
    server.update("Kompilacja huba " + release.version)
    build_release(i, release, web, build)

    units = units_for_release(release.source)
    previous = previous_services(i, MANAGED_UNITS)
    backup_folder = None
    archive = None
    sql_backup = None
    files_changed = False
    db_changed = False
    services_changed = False
    try:
        if old is not None:
            indexed, retire = checked_upgrade_files(i, release, web.node_dir, source_inventory)
            services_changed = True
            disable_site(i)
            stop_services(i, MANAGED_UNITS, previous[1])
            recovery.check_stopped(i)
            check_bindings(i, web_endpoint, hub, web.scheme)

            server.update("Kopia starej bazy i plików instalacji")
            i.directory(i.BACKUP_DIR, 0o700)
            backup_folder = Path(tempfile.mkdtemp(prefix=form.source.name + "-web-upgrade-", dir=i.BACKUP_DIR))
            print(f"Kopia aktualizacji {backup_folder}", flush=True)
            recovery.journal(backup_folder, "preparing", source=previous_release, target=release.version)
            sql_backup = backup_database(old, backup_folder)
            archive = recovery.snapshot_files(backup_folder, hub_home=form.hub_home)
            recovery.journal(backup_folder, "backed-up", sql_sha256=sql_backup[1], files_sha256=archive[1])

            if form.preserve_accounts:
                record = {**installed, "plan": plan}
            else:
                record = {"plan": plan, "id": secrets.token_hex(32),
                          "web_password": secrets.token_hex(32), "hub_token": secrets.token_hex(32)}
            files_changed = True
            recovery.remove_managed_units(i, indexed, units)
            if os.path.lexists(recovery.SITE):
                recovery.verify_managed_file(indexed[recovery.SITE]).unlink()
            i.run("systemctl", "daemon-reload")
            i.publish_installation_record(record, replace=True)
            if form.database_mode == "copy":
                target.require_empty()
                db_changed = True
                target.restore_tables(*sql_backup[:2])
                observed = target.installed_release(installed["id"])
                recovery.require(observed == previous_release, "Kopia bazy ma inny stan instalacji")
        else:
            check_bindings(i, web_endpoint, hub, web.scheme)
            record = i.installation_record(plan, persist=False)
            archive = recovery.snapshot_files(temporary, require_installation=False, hub_home=form.hub_home)
            files_changed = True
            i.directory(i.CONFIG, 0o700)
            i.publish_installation_record(record, replace=installed is not None)
            retire = []

        server.update("Instalowanie huba i WebAdmin")
        i.create_hub_user(paths)
        i.prepare_hub_state(record, form.target.password, replace=True)
        if generate:
            if paths.ssl and Path(certificate.chain).is_relative_to(paths.ssl):
                i.directory(paths.ssl, 0o700)
                i.directory(paths.ssl / "hub", 0o700)
            generate_hub_certificate(i, hub, certificate)
        requested = {
            "hub": (form.hub_certificate_mode, form.hub_certificate_directory),
            "webadmin": (form.web_certificate_mode, form.web_certificate_directory),
        }
        web_endpoint, hub = i.configure_certificates(
            web_endpoint, hub, paths, source=release.source,
            replace_targets={target for target, (mode, directory) in requested.items() if mode != "auto" or directory},
            modes={target: mode for target, (mode, _) in requested.items() if mode != "auto"},
        )
        manifest = publish_release(i, release, web, web_endpoint, build, paths)
        for entry in retire:
            if os.path.lexists(entry["installed_path"]):
                recovery.verify_managed_file(entry).unlink()
        generated_chain = paths.hub / "tls/fullchain.pem"
        if Path(certificate.chain) == generated_chain:
            manifest.extend([
                {"component": "config", "installed_path": certificate.chain,
                 "source_path": "generated:adcs-cert", "is_secret": False},
                {"component": "config", "installed_path": certificate.key,
                 "source_path": "generated:adcs-key", "is_secret": True},
            ])

        server.update("Migracje MariaDB i przygotowanie kont")
        if not db_changed and form.database_mode != "same":
            target.require_empty()
        db_changed = True
        credentials = {"webadmin_owner": form.owner_password,
                       "hub_db": form.target.password, "smtp": form.smtp_password, "root": form.target.password}
        db = form.target
        i.bootstrap(record, web_endpoint, db.name, db.user, db.user, db.host, db.port, db.socket or "",
                    form.web_owner, form.owner_email, form.previous_hub_owner, credentials, form.smtp,
                    web_scheme=web.scheme, existing_database_account=True, keep_owners=form.preserve_accounts)
        if form.smtp:
            server.update("Test wysyłania SMTP")
            verify_smtp_delivery(i, form.smtp, form.hub_home)
        i.install_hub(hub, db.name, db.user, db.host, db.port, db.socket or "",
                      trusted_certificate=certificate.public_trust, source=release.source, replace=True,
                      hub_home=form.hub_home, hub_name=form.hub_name)
        i.record_inventory(record, db.host, db.port, db.socket or "", db.name, db.user, db.password,
                           manifest, source=release.source)
        server.update("Uruchamianie usług")
        services_changed = True
        activate(i, units)
        result = get_result(i, web_endpoint, hub, Certificate(hub.fullchain, hub.private_key, certificate.public_trust), web.scheme)
        if backup_folder:
            recovery.journal(backup_folder, "installed", version=release.version)
        return result
    except (Exception, KeyboardInterrupt):
        if backup_folder:
            recovery.recovery_journal(backup_folder, "rollback-required")
        try:
            if services_changed:
                disable_site(i)
                stop_services(i, MANAGED_UNITS, previous_services(i, MANAGED_UNITS)[1])
                for unit, (_active, enabled) in previous[1].items():
                    if not enabled and Path("/etc/systemd/system", unit).is_file():
                        i.run("systemctl", "disable", unit)
            if db_changed:
                if form.database_mode == "same":
                    backup, checksum, tables, procedures = sql_backup
                    target.remove_new_objects(tables, procedures)
                    target.restore_tables(backup, checksum)
                else:
                    target.remove_new_objects(set(), set())
            if files_changed and archive:
                recovery.restore_files(backup_folder or temporary, *archive, hub_home=form.hub_home)
                i.run("systemctl", "daemon-reload")
            if services_changed:
                restart_previous(i, previous)
            if backup_folder:
                recovery.recovery_journal(backup_folder, "rolled-back")
        except (Exception, KeyboardInterrupt):
            if backup_folder:
                recovery.recovery_journal(backup_folder, "rollback-failed")
                print("Użyj zapisanej kopii aktualizacji do odtworzenia instalacji.", file=sys.stderr)
            else:
                print("Instalacja została przerwana w trakcie wycofywania zmian.", file=sys.stderr)
        raise


def run_web_install(i, additional_sources, setup_port=None):
    recovery.require(os.geteuid() == 0 and i.platform_id() in {"debian", "ubuntu"},
                     "Uruchom instalator jako root na Debianie lub Ubuntu z systemd")
    check_packages(i)
    recovery.require(sys.stdin.isatty(), "Uruchom instalator w terminalu, aby wybrać protokół i odbierać status")
    os.umask(0o077)
    sources = [i.SOURCE, *(approved_checkout(path) for path in additional_sources)]
    releases = {}
    for source in sources:
        release = release_for(i, source)
        recovery.require(release.version not in releases, "Ta sama wersja występuje w kilku katalogach")
        releases[release.version] = release
    web = terminal_settings(i)
    with install_lock(), ExitStack() as stack:
        packages = i.missing_packages(auto_install=True)
        if packages:
            i.run("apt-get", "update", umask=0o022)
            i.run("apt-get", "install", "-y", "--no-install-recommends", *packages, umask=0o022)
        saved = i.read_owned(i.INSTALL_RECORD)
        installed = json.loads(saved) if saved is not None else None
        options = {
            "web_domain": web.domain, "hub_domain": installed["plan"]["hub"]["domain"] if installed else web.domain,
            "previous_web_domain": installed["plan"]["webadmin"]["domain"] if installed else None,
            "scheme": web.scheme, "can_upgrade": installed is not None, "versions": list(releases),
            "hub_home_base": str(HOME_BASE),
            "default_hub_name": DEFAULT_HUB_NAME,
            "max_hub_name_bytes": MAX_HUB_NAME_BYTES,
        }
        workspace = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="dc24h-setup-", dir="/run")))
        group = grp.getgrnam("www-data").gr_gid
        os.chown(workspace, 0, group)
        workspace.chmod(0o750)
        socket_path = workspace / "setup.sock"
        token = secrets.token_urlsafe(32)
        server = stack.enter_context(SetupServer(socket_path, token, options,
                                                 lambda values: form_settings(i, web, installed, releases, values)))
        os.chown(socket_path, 0, group)
        socket_path.chmod(0o660)
        server.origin = stack.enter_context(publish_setup_site(i, web, socket_path, setup_port))
        server.run()
        print(f"Otwórz instalator {server.origin}/", flush=True)
        print(f"Kod instalatora {token}", flush=True)
        try:
            form = server.jobs.get()
            work = stack.enter_context(tempfile.TemporaryDirectory(prefix="dc24h-deploy-", dir="/var/tmp"))
            result = deploy(i, server, web, form, releases[form.release], installed, Path(work))
        except (Exception, KeyboardInterrupt) as error:
            message = str(error) if isinstance(error, (recovery.UpgradeError, i.InstallationError)) else (
                "Instalacja nie powiodła się. Szczegóły są w terminalu.")
            server.finish({"state": "failed", "message": message})
            raise
        print(f"WebAdmin {result['webadmin']}\nADCS {result['adcs']}", flush=True)
        if result["adc"]:
            print(f"ADC {result['adc']}", flush=True)
        server.finish(result)
