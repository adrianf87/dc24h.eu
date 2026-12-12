"""Browser installer regressions using private temporary paths and no system services."""

import errno
import http.client
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import install_dc24h as installer
from dc24h_certificates import CertificateError, CertificateStore, FILES, certbot_files, verify_files
from dc24h_upgrade import UpgradeError, digest
from dc24h_web_install import (
    Certificate, WebSettings, certificate_from, check_packages, endpoint_settings, form_settings,
    setup_apache_config, terminal_settings, verify_smtp_delivery,
)
from dc24h_web_setup import SetupServer
from dc24h_web_upgrade import release_for, shipped_procedures


class UnixHttp(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=5)
        self.path = str(path)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


class ListenerProbeTests(unittest.TestCase):
    loopbacks = ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1"))

    @staticmethod
    @contextmanager
    def listener(family, address):
        with socket.socket(family, socket.SOCK_STREAM) as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if family == socket.AF_INET6:
                listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            listener.bind((address, 0))
            listener.listen(1)
            yield listener

    def test_listener_probe_allows_reuse_after_time_wait(self):
        for family, address in self.loopbacks:
            with self.subTest(address=address):
                with self.listener(family, address) as listener:
                    port = listener.getsockname()[1]
                    with socket.create_connection((address, port), timeout=3) as client:
                        server, _ = listener.accept()
                        with server:
                            server.settimeout(3)
                            # The server sends the first FIN and enters TIME_WAIT.
                            server.shutdown(socket.SHUT_WR)
                            self.assertEqual(client.recv(1), b"")
                            client.shutdown(socket.SHUT_WR)
                            self.assertEqual(server.recv(1), b"")

                with socket.socket(family, socket.SOCK_STREAM) as old_probe:
                    with self.assertRaises(OSError) as caught:
                        old_probe.bind((address, port))
                    self.assertEqual(caught.exception.errno, errno.EADDRINUSE)
                installer.verify_tcp_listener("ADCS", address, port)

    def test_listener_probe_reports_occupied_ports_and_accepts_released_ports(self):
        for family, address in self.loopbacks:
            with self.subTest(address=address):
                with self.listener(family, address) as active:
                    port = active.getsockname()[1]
                    with self.assertRaises(installer.InstallationError) as caught:
                        installer.verify_tcp_listener("ADCS", address, port)
                    message = str(caught.exception)
                    self.assertIn(f"ADCS listener {installer.listener_address(address, port)} is unavailable", message)
                    self.assertIn(f"[errno {errno.EADDRINUSE}]", message)
                    self.assertIn(os.strerror(errno.EADDRINUSE), message)
                installer.verify_tcp_listener("ADCS", address, port)

    def test_ipv6_wildcard_probe_keeps_ipv4_separate(self):
        with self.listener(socket.AF_INET, "127.0.0.1") as active:
            installer.verify_tcp_listener("ADCS", "::", active.getsockname()[1])


class WebInstallerTests(unittest.TestCase):
    def setUp(self):
        self.web = WebSettings("http", "panel.example.test", "80", "127.0.0.1", "", None, "/opt/node24-release", "2")
        self.release = release_for(installer, ROOT)
        self.releases = {self.release.version: self.release}
        self.values = {
            "action": "new", "db_name": "dc24h_test_install", "db_host": "127.0.0.1", "db_port": "3306",
            "db_user": "dc24h_app", "db_password": "Existing.DbPassword42", "domain_mode": "keep",
            "web_owner": "PanelOwner", "web_password": "Fixture.PanelPassword-42!",
            "owner_email": "owner@example.test", "smtp_host": "smtp.example.test",
            "smtp_port": "465", "smtp_user": "mail@example.test", "smtp_password": "Fixture.MailPassword-44!",
            "smtp_starttls": "false",
        }

    def test_apache_and_mariadb_are_required_before_installing(self):
        installed = SimpleNamespace(returncode=0, stdout="installed")
        missing = SimpleNamespace(returncode=1, stdout="")
        with patch("dc24h_web_install.subprocess.run", side_effect=[missing, installed, missing]) as process:
            with self.assertRaisesRegex(UpgradeError, "apache2.*mariadb-client"):
                check_packages(installer)
        self.assertEqual([call.args[0][-1] for call in process.call_args_list],
                         ["apache2", "mariadb-server", "mariadb-client"])

    def test_terminal_https_asks_certificate_type_then_domain_and_directory(self):
        choices = iter(("2", "2", "panel.example.test", "/etc/letsencrypt/live/panel.example.test", "443"))
        with patch.object(installer, "ask", side_effect=lambda *args: next(choices)) as ask, \
             patch.object(installer, "default_node_dir", return_value="/usr"), \
             patch("dc24h_web_install.Path.is_file", return_value=True), \
             patch.object(installer, "validate_node_version"), \
             patch.object(installer, "detect_wan_ipv4", return_value="127.0.0.1"), \
             patch.object(installer, "run", return_value=SimpleNamespace(stdout="2\n")), \
             patch("dc24h_web_install.certificate_from", return_value="fixture") as load:
            settings = terminal_settings(installer)
        self.assertEqual(settings.scheme, "https")
        self.assertEqual(settings.certificate_mode, "letsencrypt")
        self.assertEqual(ask.call_args_list[3].args[2], "/etc/letsencrypt/live/panel.example.test")
        load.assert_called_once_with(installer, "/etc/letsencrypt/live/panel.example.test", "panel.example.test", "letsencrypt")

    def test_custom_certificate_and_setup_vhost(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            subprocess.run(
                ["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
                 "-subj", "/CN=panel.example.test", "-addext", "subjectAltName=DNS:panel.example.test",
                 "-out", str(path / "cert.pem"), "-keyout", str(path / "privkey.pem")],
                check=True, capture_output=True,
            )
            cert = certificate_from(installer, str(path), "panel.example.test", "custom")
            self.assertFalse(cert.public_trust)
            with self.assertRaises(installer.InstallationError):
                certificate_from(installer, str(path), "wrong.example.test", "custom")
            web = WebSettings("https", "panel.example.test", "443", "127.0.0.1", "custom", cert, "/usr", "1")
            tls = setup_apache_config(web, "/run/setup.sock", "17178")
            self.assertIn("Listen 127.0.0.1:17178 https", tls)
            self.assertIn('SSLCertificateFile "' + str(path / "cert.pem") + '"', tls)
            self.assertNotIn("SSLEngine", setup_apache_config(self.web, "/run/setup.sock", "17178"))
            (path / "cert.pem").rename(path / "fullchain.pem")
            verify_files(path, "panel.example.test", public_trust=False)
            with self.assertRaises(CertificateError):
                verify_files(path, "wrong.example.test", public_trust=False)

    @patch("dc24h_certificates._TRUSTED_OWNER_UID", os.geteuid())
    def test_independent_certificate_sources_and_invalid_update_preserves_selection(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            store = CertificateStore(path / "ssl")
            domains = {"hub": "hub.example.test", "webadmin": "panel.example.test"}
            inputs = {}
            for target, domain in domains.items():
                source = path / target
                source.mkdir(mode=0o700)
                chain, key = [source / name for name in FILES]
                subprocess.run(
                    ["openssl", "req", "-x509", "-nodes", "-newkey", "ec",
                     "-pkeyopt", "ec_paramgen_curve:prime256v1", "-days", "1",
                     "-subj", "/CN=" + domain, "-addext", "subjectAltName=DNS:" + domain,
                     "-out", str(chain), "-keyout", str(key)], check=True, capture_output=True,
                )
                inputs[target] = (chain, key)
                store.import_files(target, domain, str(chain), str(key), "custom")
            store.save_domains(domains)
            settings = store.status()
            self.assertEqual({name: entry["domain"] for name, entry in settings.items()}, domains)
            with patch("dc24h_certificates._TRUSTED_OWNER_UID", os.geteuid() + 1):
                with self.assertRaisesRegex(CertificateError, "Unsafe certificate directory"):
                    store.status()
            hub, panel = store.current("hub"), store.current("webadmin")
            self.assertEqual((hub / "fullchain.pem").read_bytes(), inputs["hub"][0].read_bytes())
            self.assertEqual((panel / "fullchain.pem").read_bytes(), inputs["webadmin"][0].read_bytes())
            self.assertEqual((hub / "privkey.pem").stat().st_mode & 0o777, 0o600)

            staged = Path(settings["hub"]["staged_directory"])
            (staged / "privkey.pem").write_bytes(inputs["webadmin"][1].read_bytes())
            previous = hub.readlink()
            with self.assertRaises(CertificateError):
                store.select("hub", domains["hub"], "custom")
            self.assertEqual(hub.readlink(), previous)

            live = path / "letsencrypt/live"
            archive = live.with_name("archive")
            lineage = live / "panel.example.test-0001"
            archived = archive / lineage.name
            lineage.mkdir(parents=True)
            archived.mkdir(parents=True)
            for name, original in zip(FILES, inputs["webadmin"]):
                destination = archived / name.replace(".pem", "1.pem")
                destination.write_bytes(original.read_bytes())
                (lineage / name).symlink_to(Path("../../archive") / lineage.name / destination.name)
            with patch("dc24h_certificates.LIVE", live), patch("dc24h_certificates.ARCHIVE", archive):
                self.assertEqual(certbot_files(lineage), [file.read_bytes() for file in inputs["webadmin"]])
                with patch("dc24h_certificates.verify_files", wraps=lambda directory, domain, **_:
                           verify_files(directory, domain, public_trust=False)) as check:
                    store.select("webadmin", domains["webadmin"], "letsencrypt", str(lineage))
                    self.assertTrue(check.call_args.kwargs["public_trust"])
                self.assertEqual(store.status()["webadmin"]["directory"], str(lineage))
                self.assertEqual(hub.readlink(), previous)
                with self.assertRaises(CertificateError):
                    store.select("webadmin", domains["webadmin"], "letsencrypt", str(live / "../archive"))

    def test_fresh_install_has_one_owner_for_both_interfaces(self):
        form = form_settings(installer, self.web, None, self.releases, self.values)
        self.assertEqual(form.web_owner, self.values["web_owner"])
        self.assertIsNone(form.previous_hub_owner)
        self.assertEqual(form.owner_password, self.values["web_password"])
        self.assertEqual(form.hub_domain, form.web_domain)
        self.assertEqual(form.hub_home, "/var/lib/dc24h.eu/panel.example.test")
        self.assertNotIn(form.owner_password, repr(form))
        values = {**self.values, "domain_mode": "split", "web_domain": "new-panel.example.test",
                  "hub_domain": "hub.example.test"}
        form = form_settings(installer, self.web, None, self.releases, values)
        self.assertEqual(form.web_domain, "new-panel.example.test")
        self.assertEqual(form.hub_domain, "hub.example.test")
        self.assertEqual(form.hub_home, "/var/lib/dc24h.eu/hub.example.test")
        named = form_settings(installer, self.web, None, self.releases, {**values, "hub_name": "Polska"})
        self.assertEqual(named.hub_name, "Polska")
        self.assertEqual(named.hub_home, "/var/lib/dc24h.eu/polska")
        custom = {**values, "hub_name": "Europe", "hub_home": "/srv/dc24h/hub-one"}
        configured = form_settings(installer, self.web, None, self.releases, custom)
        self.assertEqual((configured.hub_name, configured.hub_home), ("Europe", custom["hub_home"]))
        for invalid in ("Polska\nEurope", "ą" * 33, "..\u200b"):
            with self.subTest(name=invalid), self.assertRaisesRegex(UpgradeError, "nazwę huba"):
                form_settings(installer, self.web, None, self.releases, {**custom, "hub_name": invalid})
        for path in ("relative/hub", "/srv/../etc/hub", "/var/lib/dc24h-stage3/other", "/srv/hub%d"):
            with self.subTest(path=path), self.assertRaisesRegex(UpgradeError, "katalogu domowego"):
                form_settings(installer, self.web, None, self.releases, {**custom, "hub_home": path})

    def test_browser_install_selects_certificate_sources_independently(self):
        web_certificate = Certificate("/etc/letsencrypt/live/panel.example.test/fullchain.pem",
                                      "/etc/letsencrypt/live/panel.example.test/privkey.pem", True)
        hub_certificate = Certificate("/srv/input/hub/fullchain.pem", "/srv/input/hub/privkey.pem", False)
        web = WebSettings("https", self.web.domain, "443", self.web.bind, "letsencrypt", web_certificate, "/usr", "1")
        form = form_settings(installer, web, None, self.releases, {
            **self.values, "domain_mode": "split", "web_domain": self.web.domain, "hub_domain": "hub.example.test",
            "web_cert_mode": "letsencrypt", "hub_cert_mode": "custom", "hub_cert_dir": "/srv/input/hub",
        })
        with patch("dc24h_web_install.certificate_from", side_effect=[web_certificate, hub_certificate]) as load, \
             patch.object(installer, "resolve_bind_ipv6", return_value=None):
            https, hub, certificate, generated = endpoint_settings(installer, web, form, None)
        self.assertEqual(https.fullchain, web_certificate.chain)
        self.assertEqual(hub.fullchain, hub_certificate.chain)
        self.assertEqual(certificate, hub_certificate)
        self.assertFalse(generated)
        self.assertEqual([call.args[1:] for call in load.call_args_list], [
            ("/etc/letsencrypt/live/panel.example.test", "panel.example.test", "letsencrypt"),
            ("/srv/input/hub", "hub.example.test", "custom"),
        ])

    def test_smtp_sender_is_independent_of_owner(self):
        form = form_settings(installer, self.web, None, self.releases, self.values)
        self.assertEqual(form.smtp["SMTP_FROM"], self.values["smtp_user"])
        self.assertNotEqual(form.smtp["SMTP_FROM"], form.owner_email)
        alias = {**self.values, "smtp_from": "authorized@example.test"}
        self.assertEqual(form_settings(installer, self.web, None, self.releases, alias).smtp["SMTP_FROM"],
                         alias["smtp_from"])
        with self.assertRaisesRegex(UpgradeError, "adres nadawcy"):
            form_settings(installer, self.web, None, self.releases, {**self.values, "smtp_user": "login"})
        self.assertEqual(form_settings(installer, self.web, None, self.releases,
                         {**alias, "smtp_user": "login"}).smtp["SMTP_FROM"], alias["smtp_from"])

    def test_upgrade_can_replace_smtp_without_replacing_owner(self):
        old = {"plan": {"database": self.values["db_name"], "hub": {"domain": "hub.example.test"},
                        "webadmin": {"domain": "panel.example.test"},
                        "webadmin_owner": "PreviousPanel", "hub_owner": "PreviousOwner"}}
        values = {**self.values, "action": "upgrade", "release": self.release.version, "database_mode": "same"}
        original = form_settings(installer, self.web, old, self.releases, values)
        self.assertFalse(original.smtp)
        self.assertIsNone(original.hub_home)
        old["plan"]["hub_home"] = "/srv/dc24h/recorded"
        self.assertEqual(form_settings(installer, self.web, old, self.releases, values).hub_home,
                         old["plan"]["hub_home"])
        with self.assertRaisesRegex(UpgradeError, "katalogu zapisanego"):
            form_settings(installer, self.web, old, self.releases, {**values, "hub_home": "/srv/dc24h/other"})
        form = form_settings(installer, self.web, old, self.releases, {**values, "smtp_mode": "replace"})
        self.assertTrue(form.preserve_accounts)
        self.assertEqual(form.web_owner, "PreviousPanel")
        self.assertEqual(form.owner_password, "")
        self.assertEqual(form.owner_email, "")
        self.assertEqual(form.smtp["SMTP_FROM"], self.values["smtp_user"])
        with patch.object(installer, "run") as run:
            installer.bootstrap({"id": "a" * 64, "web_password": "b" * 64},
                installer.Endpoint(self.web.domain, self.web.bind, self.web.bind, self.web.port, "", ""),
                form.target.name, form.target.user, form.target.user, form.target.host, form.target.port, "",
                form.web_owner, "", form.previous_hub_owner,
                {"webadmin_owner": "", "hub_db": form.target.password, "root": form.target.password,
                 "smtp": form.smtp_password}, form.smtp, existing_database_account=True, keep_owners=True)
        fields = dict(line.split("=", 1) for line in run.call_args.kwargs["input"].decode().splitlines())
        self.assertEqual(fields["SMTP_REPLACE"], "true")
        self.assertEqual(fields["KEEP_OWNERS"], "true")
        self.assertEqual(fields["SMTP_FROM"], self.values["smtp_user"])

    def test_smtp_submission_uses_installed_service_account_and_fails_closed(self):
        smtp = {"SMTP_FROM": "mail@example.test"}
        with patch.object(installer, "run") as run:
            verify_smtp_delivery(installer, smtp)
        self.assertEqual(run.call_args.args[:4], ("runuser", "-u", "dc24h-webadmin", "--"))
        self.assertIn(b"From: mail@example.test\nTo: mail@example.test", run.call_args.kwargs["input"])
        with patch.object(installer, "run") as run:
            verify_smtp_delivery(installer, smtp, "/srv/dc24h/hub-one")
        self.assertIn("--file=/srv/dc24h/hub-one/webadmin/mail/.msmtprc", run.call_args.args)
        with patch.object(installer, "run", side_effect=subprocess.CalledProcessError(65, "msmtp")):
            with self.assertRaisesRegex(UpgradeError, "Test SMTP"):
                verify_smtp_delivery(installer, smtp)

    def test_fresh_bootstrap_provisions_the_same_owner_for_hub_and_webadmin(self):
        form = form_settings(installer, self.web, None, self.releases, self.values)
        db = form.target
        record = {"id": "a" * 64, "web_password": "b" * 64, "plan": {"hub_home": form.hub_home}}
        web = installer.Endpoint(self.web.domain, self.web.bind, self.web.bind, self.web.port, "", "")
        credentials = {"webadmin_owner": form.owner_password, "hub_db": db.password,
                       "smtp": form.smtp_password, "root": db.password}
        with patch.object(installer, "run") as run:
            installer.bootstrap(record, web, db.name, db.user, db.user, db.host, db.port, db.socket or "",
                                form.web_owner, form.owner_email, form.previous_hub_owner, credentials, form.smtp,
                                web_scheme=self.web.scheme, existing_database_account=True)
        run.assert_called_once()
        self.assertEqual(run.call_args.args, ("/usr/local/sbin/dc24h-stage4-init", "--stdin"))
        fields = dict(line.split("=", 1) for line in run.call_args.kwargs["input"].decode().splitlines())
        self.assertEqual(fields["HUB_OWNER_SHARED"], "true")
        self.assertEqual(fields["KEEP_OWNERS"], "false")
        self.assertEqual(fields["ADMIN_USERNAME"], self.values["web_owner"])
        self.assertEqual(fields["HUB_OWNER_USERNAME"], fields["ADMIN_USERNAME"])
        self.assertEqual(fields["HUB_OWNER_PASSWORD"], fields["ADMIN_INITIAL_PASSWORD"])
        self.assertEqual(fields["OWNER_ADC_CID"], "")
        self.assertEqual(fields["HUB_HOME"], form.hub_home)

    def test_second_owner_fields_cannot_bypass_shared_account(self):
        for fields in ({"shared_owner": "no"}, {"hub_owner": "OtherOwner"},
                       {"hub_password": "Fixture.OtherPassword-44!"}, {"owner_cid": "A" * 39}):
            with self.subTest(fields=tuple(fields)), self.assertRaisesRegex(UpgradeError, "jednym kontem"):
                form_settings(installer, self.web, None, self.releases, {**self.values, **fields})

    def test_owner_password_stays_distinct_from_service_credentials(self):
        for key in ("db_password", "smtp_password"):
            with self.subTest(key=key), self.assertRaisesRegex(UpgradeError, "różnych haseł"):
                form_settings(installer, self.web, None, self.releases,
                              {**self.values, key: self.values["web_password"]})

    def test_browser_form_has_no_second_owner_controls(self):
        markup = (ROOT / "scripts/web-installer/index.html").read_text(encoding="utf-8")
        script = (ROOT / "scripts/web-installer/setup.js").read_text(encoding="utf-8")
        self.assertEqual(markup.count('name="web_owner"'), 1)
        self.assertEqual(markup.count('name="web_password"'), 1)
        for key in ("shared_owner", "hub_owner", "hub_password", "hub-account", "owner_cid"):
            self.assertNotIn(key, markup)
            self.assertNotIn(key, script)

    def test_upgrade_selects_a_release_and_one_of_three_database_modes(self):
        old = {"plan": {"database": "previous_hub", "hub": {"domain": "old-hub.example.test"},
                        "webadmin": {"domain": "old-panel.example.test"},
                        "webadmin_owner": "PreviousPanel", "hub_owner": "PreviousOwner"}}
        shared = {**self.values, "action": "upgrade", "release": self.release.version}
        same = form_settings(installer, self.web, old, self.releases,
                             {**shared, "database_mode": "same", "db_name": "previous_hub"})
        self.assertIs(same.target, same.source)
        self.assertEqual(same.web_owner, "PreviousPanel")
        self.assertEqual(same.previous_hub_owner, "PreviousOwner")
        self.assertFalse(same.owner_password)
        self.assertEqual(same.web_domain, "old-panel.example.test")
        self.assertEqual(same.hub_domain, "old-hub.example.test")
        separate = {**shared, "old_db_name": "previous_hub", "old_db_host": "old-db.example.test",
                    "old_db_port": "4406", "old_db_user": "old_hub", "old_db_password": "Existing.OldSecret42"}
        copied = form_settings(installer, self.web, old, self.releases, {**separate, "database_mode": "copy"})
        fresh = form_settings(installer, self.web, old, self.releases, {**separate, "database_mode": "fresh"})
        self.assertTrue(copied.preserve_accounts)
        self.assertEqual(copied.previous_hub_owner, "PreviousOwner")
        self.assertFalse(fresh.preserve_accounts)
        self.assertIsNone(fresh.previous_hub_owner)
        self.assertEqual(fresh.owner_password, self.values["web_password"])
        self.assertNotEqual(fresh.target.name, fresh.source.name)
        self.assertEqual(fresh.web_owner, self.values["web_owner"])
        with self.assertRaisesRegex(UpgradeError, "release"):
            form_settings(installer, self.web, old, self.releases, {**separate, "release": "/etc", "database_mode": "copy"})

    def test_current_upgrade_manifest_and_inventory_metadata(self):
        release_prefix = "0.9.20-rc.1+build."
        rc2_prefix = "0.9.20-rc.2+build."
        meta = installer.release_metadata(ROOT)
        current_version = meta["hub_version"]
        build_match = re.fullmatch(re.escape(rc2_prefix) + r"([1-9][0-9]*)", current_version)
        self.assertIsNotNone(build_match, f"Unexpected RC.2 version: {current_version}")
        current_build = int(build_match[1])
        self.assertEqual(self.release.version, current_version)
        self.assertEqual(meta["webadmin_version"], self.release.version)
        self.assertEqual(meta["db_schema_version"], f"dc24h.eu RC.2 Build {current_build}")
        self.assertEqual(meta["release_name"], meta["db_schema_version"])
        self.assertEqual((self.release.hub_migration, self.release.webadmin_migration), (13, 11))
        expected = tuple(f"{release_prefix}{build}" for build in range(20, 42)) + tuple(
            f"{rc2_prefix}{build}" for build in range(42, current_build + 1))
        self.assertEqual(self.release.from_versions, expected)
        for version in expected:
            self.release.accepts({"version": version, "native": 12, "webadmin": 7})
        for build in range(53, current_build + 1):
            with self.subTest(installed_build=build):
                self.release.accepts({"version": f"{rc2_prefix}{build}", "native": 13, "webadmin": 11})
        for current in ({"version": f"{rc2_prefix}{current_build + 1}", "native": 12, "webadmin": 7},
                        {"version": f"{release_prefix}{current_build}", "native": 12, "webadmin": 7},
                        {"version": expected[-2], "native": 14, "webadmin": 6},
                        {"version": expected[-2], "native": 12, "webadmin": 12}):
            with self.assertRaises(UpgradeError):
                self.release.accepts(current)
        previous_version = f"{release_prefix}38"
        legacy = json.loads((ROOT / "config/upgrades" / f"{previous_version}.json").read_text())
        self.assertEqual(legacy["version"], previous_version)
        self.assertNotIn(expected[-1], legacy["from"])
        self.assertEqual((legacy["hub_migration"], legacy["webadmin_migration"]), (12, 8))

    def test_catalog_versions_and_procedures_match_the_shipped_sql(self):
        self.release.accepts({"version": self.release.version, "native": self.release.hub_migration,
                              "webadmin": self.release.webadmin_migration})
        with self.assertRaises(UpgradeError):
            self.release.accepts({"version": "0.1.0", "native": 1, "webadmin": 1})
        directory = ROOT / "database/stage4"
        checksums = [[str(index), digest(path)] for index, path in enumerate(sorted(directory.glob("*.sql")), 1)]
        sql = shipped_procedures(directory, checksums)
        self.assertIn("DELIMITER //", sql)
        self.assertIn("WHERE a.id=aid AND a.role='owner' AND a.revision=expected", sql)
        self.assertIn("CREATE OR REPLACE PROCEDURE stage4_confirm_registration", sql)
        checksums[-1][-1] = "x" * 64
        with self.assertRaisesRegex(UpgradeError, "ledger"):
            shipped_procedures(directory, checksums)

    def test_browser_endpoint_requires_token_and_same_origin_and_accepts_one_install(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "setup.sock"
            validate = lambda values: form_settings(installer, self.web, None, self.releases, values)
            with SetupServer(path, "fixture-token", {"versions": list(self.releases)}, validate) as server:
                server.origin = "http://panel.example.test:17178"
                server.run()

                def request(method, route, payload=None, headers=None):
                    connection = UnixHttp(path)
                    try:
                        connection.request(method, route, payload, headers or {})
                        response = connection.getresponse()
                        return response.status, response.read()
                    finally:
                        connection.close()

                headers = {"Content-Type": "application/json", "Origin": server.origin,
                           "X-DC24H-Setup-Token": "fixture-token"}
                body = json.dumps(self.values)
                self.assertEqual(request("GET", "/")[0], 200)
                self.assertEqual(request("GET", "/status")[0], 403)
                # Rejections below must happen before the server reads the body.
                # Send only headers with the intended length, avoiding a race between
                # http.client's separate body write and the server closing the socket.
                reject_headers = {**headers, "Content-Length": str(len(body.encode("utf-8")))}
                self.assertEqual(request("POST", "/install", headers={**reject_headers, "Origin": "http://other.test"})[0], 403)
                self.assertEqual(request("POST", "/install", headers={**reject_headers, "X-DC24H-Setup-Token": "invalid"})[0], 403)
                self.assertEqual(request("POST", "/install", headers={
                    key: value for key, value in reject_headers.items() if key != "X-DC24H-Setup-Token"
                })[0], 403)
                self.assertTrue(server.jobs.empty())
                self.assertEqual(request("POST", "/install", '{"action":[]}', headers)[0], 400)
                self.assertEqual(request("POST", "/install", body, headers)[0], 202)
                self.assertEqual(server.jobs.get_nowait().target.name, self.values["db_name"])
                self.assertEqual(request("POST", "/install", headers=reject_headers)[0], 409)
                self.assertTrue(server.jobs.empty())
                response = request("GET", "/status", headers=headers)
                self.assertEqual(response[0], 200)
                self.assertNotIn(self.values["db_password"].encode(), response[1])


if __name__ == "__main__":
    unittest.main()
