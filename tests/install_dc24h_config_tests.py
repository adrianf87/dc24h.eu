#!/usr/bin/env python3
"""Unit tests for scripts/install_dc24h.py config loading, IPv4/IPv6 binds and credentials."""
from configparser import ConfigParser
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import unittest
from unittest.mock import call, patch
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))


def load_installer():
    spec = importlib.util.spec_from_file_location("install_dc24h", ROOT / "scripts" / "install_dc24h.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class InstallConfigTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_installer()

    def test_config_file_loading_explicit_passwords_ssl465_and_summary_txt(self):
        ipv6_detection = patch.object(self.mod, "detect_wan_ipv6", return_value="2001:db8::10")
        ipv6_detection.start()
        self.addCleanup(ipv6_detection.stop)
        with tempfile.TemporaryDirectory(prefix="dc24h-inst-cfg-") as tmp:
            base = Path(tmp)
            node_dir = base / "node24"
            (node_dir / "bin").mkdir(parents=True)
            (node_dir / "bin" / "node").write_text("#!/bin/sh\necho v24.22.3\n", encoding="utf-8")
            (node_dir / "bin" / "npm").write_text("#!/bin/sh\necho 11.0.0\n", encoding="utf-8")
            fullchain = base / "fullchain.pem"
            privkey = base / "privkey.pem"
            fullchain.write_text("dummy", encoding="utf-8")
            privkey.write_text("dummy", encoding="utf-8")
            creds_out = base / "dc24h-credentials.txt"
            conf = base / "install-dc24h.conf"
            conf.write_text(
                "\n".join([
                    f"NODE_DIR={node_dir}",
                    "BUILD_JOBS=auto",
                    "INSTALL_MISSING_PACKAGES=false",
                    "WEBADMIN_DOMAIN=hub.dc24h.eu",
                    "WEBADMIN_PUBLIC_IPV4=51.255.80.233",
                    "WEBADMIN_BIND_IPV4=51.255.80.233",
                    "WEBADMIN_PORT=2741",
                    f"WEBADMIN_TLS_FULLCHAIN={fullchain}",
                    f"WEBADMIN_TLS_PRIVATE_KEY={privkey}",
                    "HUB_REUSE_WEBADMIN=true",
                    "HUB_BIND_IPV4=51.255.80.233",
                    "HUB_PORT=8615",
                    "MARIADB_HOST=127.0.0.1",
                    "MARIADB_PORT=3306",
                    "MARIADB_SOCKET=/run/mysqld/mysqld.sock",
                    "MARIADB_DATABASE=dc24heu_db",
                    "MARIADB_RESET_EXISTING=true",
                    "MARIADB_IMPORT_EXISTING_USERS=true",
                    "MARIADB_HUB_USER=dc24heu_user",
                    "MARIADB_HUB_PASSWORD=ExplicitHubDatabasePassword2026!",
                    "MARIADB_ROOT_USER=root",
                    "MARIADB_ROOT_PASSWORD=",
                    "WEBADMIN_OWNER_LOGIN=Adrian1987",
                    "WEBADMIN_OWNER_EMAIL=admin@dc24h.eu",
                    "WEBADMIN_OWNER_PASSWORD=ExplicitWebAdminOwnerPass2026!",
                    "HUB_OWNER_LOGIN=Adrian",
                    "HUB_OWNER_CID=",
                    "HUB_OWNER_PASSWORD=ExplicitHubOwnerPass2026!",
                    "SMTP_HOST=serwer2595983.home.pl",
                    "SMTP_PORT=465",
                    "SMTP_SSL=true",
                    "SMTP_USERNAME=admin@dc24h.eu",
                    "SMTP_PASSWORD=ExistingSmtpMailboxPass99!",
                    f"CREDENTIALS_OUTPUT_FILE={creds_out}",
                ]) + "\n",
                encoding="utf-8",
            )
            os.chmod(conf, 0o644)

            settings = self.mod.load_install_settings_from_config(str(conf), "8")
            # Permission should be tightened to 0600 on read.
            self.assertEqual(stat.S_IMODE(conf.lstat().st_mode), 0o600)
            self.assertEqual(settings["jobs"], "8")
            self.assertEqual(settings["smtp"]["SMTP_PORT"], "465")
            self.assertEqual(settings["smtp"]["SMTP_STARTTLS"], "false")
            self.assertEqual(settings["webadmin_owner"], "Adrian1987")
            self.assertEqual(settings["hub_owner"], "Adrian")
            self.assertEqual(settings["hub"].port, "8615")
            self.assertEqual(settings["hub"].adc_port, "1511")
            self.assertEqual(settings["hub"].bind_ipv6, "2001:db8::10")
            self.assertEqual(settings["database"], "dc24heu_db")
            self.assertTrue(settings["reset_existing_db"])
            self.assertTrue(settings["import_existing_users"])

            creds = settings["credentials"]
            self.assertEqual(creds["webadmin_owner"], "ExplicitWebAdminOwnerPass2026!")
            self.assertEqual(creds["hub_owner"], "ExplicitHubOwnerPass2026!")
            self.assertEqual(creds["hub_db"], "ExplicitHubDatabasePassword2026!")
            self.assertEqual(creds["smtp"], "ExistingSmtpMailboxPass99!")

            meta = self.mod.release_metadata()
            saved = self.mod.write_credentials_file(
                settings["credentials_output"], meta, settings["web"], settings["hub"],
                settings["db_host"], settings["db_port"], settings["db_socket"],
                settings["database"], settings["hub_user"],
                settings["webadmin_owner"], settings["admin_email"],
                settings["hub_owner"], settings["hub_owner_cid"],
                creds, settings["smtp"],
            )
            self.assertEqual(saved, str(creds_out))
            self.assertEqual(stat.S_IMODE(creds_out.lstat().st_mode), 0o600)
            body = creds_out.read_text(encoding="utf-8")
            self.assertIn(creds["webadmin_owner"], body)
            self.assertIn(creds["hub_owner"], body)
            self.assertIn(creds["hub_db"], body)
            self.assertIn("adc://hub.dc24h.eu:1511", body)
            self.assertIn("adcs://hub.dc24h.eu:8615", body)
            self.assertIn("SSL/TLS (direct)", body)
            self.assertNotIn("ExistingSmtpMailboxPass99!", body)

            config = conf.read_text(encoding="utf-8")
            adc_conf = base / "adc.conf"
            self.assertIsNone(settings["hub_home"])
            self.assertIsNone(settings["hub_name"])
            adc_conf.write_text(config + "HUB_NAME=Polska Północ\n", encoding="utf-8")
            named = self.mod.load_install_settings_from_config(str(adc_conf), "8")
            self.assertEqual(named["hub_name"], "Polska Północ")
            self.assertEqual(self.mod.default_hub_home(named["hub_name"]), "/var/lib/dc24h.eu/polska-polnoc")
            adc_conf.write_text(config + "HUB_HOME=/srv/dc24h/hub-one\n", encoding="utf-8")
            self.assertEqual(self.mod.load_install_settings_from_config(str(adc_conf), "8")["hub_home"],
                             "/srv/dc24h/hub-one")
            adc_conf.write_text(config + "HUB_HOME=/srv/../hub-one\n", encoding="utf-8")
            with self.assertRaisesRegex(self.mod.InstallationError, "HUB_HOME"):
                self.mod.load_install_settings_from_config(str(adc_conf), "8")
            for port in ("8616", "none"):
                with self.subTest(port=port):
                    adc_conf.write_text(config + f"HUB_ADC_PORT={port}\n", encoding="utf-8")
                    hub = self.mod.load_install_settings_from_config(str(adc_conf), "8")["hub"]
                    self.assertEqual(hub.adc_port, port)
            for port, error in (("0", "HUB_ADC_PORT"), ("3306", "HUB_ADC_PORT"),
                                ("8615", "ADC and ADCS"), ("2741", "HTTPS and ADC")):
                with self.subTest(port=port):
                    adc_conf.write_text(config + f"HUB_ADC_PORT={port}\n", encoding="utf-8")
                    with self.assertRaisesRegex(self.mod.InstallationError, error):
                        self.mod.load_install_settings_from_config(str(adc_conf), "8")
            adc_conf.write_text(config.replace("HUB_PORT=8615", "HUB_PORT=1511")
                                .replace("WEBADMIN_PORT=2741", "WEBADMIN_PORT=1512"), encoding="utf-8")
            hub = self.mod.load_install_settings_from_config(str(adc_conf), "8")["hub"]
            self.assertEqual(hub.adc_port, "1513")
            for value, expected in (("::", "::"), ("2001:0DB8:0:0::2", "2001:db8::2"), ("none", None)):
                with self.subTest(ipv6=value):
                    adc_conf.write_text(config + f"HUB_BIND_IPV6={value}\n", encoding="utf-8")
                    hub = self.mod.load_install_settings_from_config(str(adc_conf), "8")["hub"]
                    self.assertEqual(hub.bind_ipv6, expected)

            # Empty or "auto" passwords must be refused (no auto-generation).
            for pw_key in ("WEBADMIN_OWNER_PASSWORD", "HUB_OWNER_PASSWORD", "MARIADB_HUB_PASSWORD"):
                for bad_val in ("", "auto"):
                    mutated = base / f"bad-{pw_key}-{bad_val or 'empty'}.conf"
                    mutated.write_text(
                        re.sub(rf"(?m)^{pw_key}=.*", f"{pw_key}={bad_val}", conf.read_text(encoding="utf-8")),
                        encoding="utf-8",
                    )
                    with self.assertRaises(self.mod.InstallationError):
                        self.mod.load_install_settings_from_config(str(mutated), "8")

            # Passwords must remain distinct and must not be silently trimmed.
            for replacement in (creds["webadmin_owner"], " " + creds["hub_owner"]):
                invalid = base / "invalid-password.conf"
                invalid.write_text(re.sub(r"(?m)^HUB_OWNER_PASSWORD=.*",
                    "HUB_OWNER_PASSWORD=" + replacement, conf.read_text(encoding="utf-8")), encoding="utf-8")
                with self.assertRaises(self.mod.InstallationError):
                    self.mod.load_install_settings_from_config(str(invalid), "8")

            # Check-only does not invoke installation, package management, or database operations.
            with patch.object(self.mod.os, "geteuid", return_value=0), \
                 patch.object(self.mod, "platform_id", return_value="ubuntu"), \
                 patch.object(self.mod, "run", return_value=SimpleNamespace(stdout="8")), \
                 patch.object(self.mod, "load_install_settings_from_config", return_value=settings), \
                 patch.object(self.mod, "validate_node_version"), \
                 patch.object(self.mod, "install") as install_mock, \
                 patch.object(self.mod, "missing_packages") as packages_mock, \
                 patch.object(self.mod, "db_operation") as db_mock:
                self.mod.check_installer_config(str(conf))
                install_mock.assert_not_called()
                packages_mock.assert_not_called()
                db_mock.assert_not_called()

            # Empty CREDENTIALS_OUTPUT_FILE is allowed (optional summary file).
            no_out = base / "no-out.conf"
            no_out.write_text(
                re.sub(r"(?m)^CREDENTIALS_OUTPUT_FILE=.*", "CREDENTIALS_OUTPUT_FILE=",
                       conf.read_text(encoding="utf-8")),
                encoding="utf-8",
            )
            self.assertEqual(self.mod.load_install_settings_from_config(str(no_out), "8")["credentials_output"], "")

            # Reject symlinks, non-.txt output paths, and colliding logins.
            link = base / "link.conf"
            link.symlink_to(conf)
            with self.assertRaises(self.mod.InstallationError):
                self.mod.load_install_settings_from_config(str(link), "8")

            bad_out = base / "bad.conf"
            bad_out.write_text(
                re.sub(r"(?m)^CREDENTIALS_OUTPUT_FILE=.*", f"CREDENTIALS_OUTPUT_FILE={base / 'creds.json'}",
                       conf.read_text(encoding="utf-8")),
                encoding="utf-8",
            )
            with self.assertRaises(self.mod.InstallationError):
                self.mod.load_install_settings_from_config(str(bad_out), "8")

            same_login = base / "same.conf"
            same_login.write_text(
                re.sub(r"(?m)^HUB_OWNER_LOGIN=.*", "HUB_OWNER_LOGIN=adrian1987",
                       conf.read_text(encoding="utf-8")),
                encoding="utf-8",
            )
            with self.assertRaises(self.mod.InstallationError):
                self.mod.load_install_settings_from_config(str(same_login), "8")

    def test_smtp_mode_defaults_and_conflicts(self):
        self.assertEqual(self.mod.smtp_settings({}), ("465", "false"))
        self.assertEqual(self.mod.smtp_settings({"SMTP_SSL": "false"}), ("587", "true"))
        self.assertEqual(self.mod.smtp_settings({"SMTP_STARTTLS": "true"}), ("587", "true"))
        self.assertEqual(self.mod.smtp_settings({"SMTP_SSL": "true", "SMTP_STARTTLS": "false",
                                                 "SMTP_PORT": "2465"}), ("2465", "false"))
        for cfg in ({"SMTP_SSL": "true", "SMTP_STARTTLS": "true"},
                    {"SMTP_SSL": "false", "SMTP_STARTTLS": "false"}, {"SMTP_PORT": "0"}):
            with self.assertRaises(self.mod.InstallationError):
                self.mod.smtp_settings(cfg)

    def test_invalid_config_diagnostics_do_not_echo_secret_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config"
            path.write_bytes(b"SMTP_PASSWORD=private\xff\n")
            with self.assertRaisesRegex(self.mod.InstallationError, "valid UTF-8"):
                self.mod.parse_config_file(path)
            path.write_text("SecretAccidentallyUsedAsKey=secret\n", encoding="utf-8")
            with self.assertRaises(self.mod.InstallationError) as err:
                self.mod.parse_config_file(path)
            self.assertNotIn("SecretAccidentallyUsedAsKey", str(err.exception))
        with self.assertRaises(self.mod.InstallationError) as err:
            self.mod.parse_bool("SecretMistakenForBoolean", "SMTP_SSL")
        self.assertNotIn("SecretMistakenForBoolean", str(err.exception))

    def test_plan_diff_and_reset_flag_in_config(self):
        saved = {
            "webadmin": {"domain": "hub.dc24h.eu", "port": "27724"},
            "database": "dc24heu_db",
        }
        current = {
            "webadmin": {"domain": "hub.dc24h.eu", "port": "2741"},
            "database": "dc24heu_db",
            "webadmin_owner": "Adrian1987",
        }
        diffs = self.mod.describe_plan_diff(saved, current)
        self.assertIn("webadmin.port: '27724' -> '2741'", diffs)
        self.assertIn("webadmin_owner: None -> 'Adrian1987'", diffs)

    def test_resume_legacy_installation_records_adc_and_ipv6(self):
        legacy = {"plan": {"hub": {"port": "8615"}}, "id": "existing"}
        plan = {"hub": {"port": "8615", "adc_port": "1511", "bind_ipv6": "2001:db8::10"}}
        unit_status = SimpleNamespace(stdout="LoadState=not-found\nActiveState=inactive\nDropInPaths=\n")
        with patch.object(self.mod, "directory"), \
             patch.object(self.mod.os.path, "lexists", return_value=False), \
             patch.object(self.mod, "run", return_value=unit_status), \
             patch.object(self.mod, "read_owned", return_value=json.dumps(legacy).encode()) as read, \
             patch.object(self.mod, "publish") as publish:
            record = self.mod.installation_record(plan)
            self.assertEqual(record, {"plan": plan, "id": "existing"})
            self.assertEqual(json.loads(publish.call_args.args[1]), record)
            read.return_value = json.dumps(record).encode()
            for key, value in (("adc_port", "1512"), ("bind_ipv6", "2001:db8::20")):
                with self.subTest(key=key), self.assertRaisesRegex(self.mod.InstallationError, rf"hub\.{key}"):
                    self.mod.installation_record({"hub": {**plan["hub"], key: value}})

    def test_add_ipv6_to_a_record_from_an_ipv4_only_host(self):
        ipv4_only = {"hub": {"port": "1512", "adc_port": "1511", "bind_ipv6": None}}
        requested = {**ipv4_only["hub"], "bind_ipv6": "2001:db8::10"}
        self.assertEqual(self.mod.plan_with_added_listeners(ipv4_only, requested), {"hub": requested})

    def test_generated_hub_listeners_and_systemd_capability(self):
        for adc_port, adcs_port, ipv6, capability in (
                ("1511", "1512", None, ""), ("1511", "1512", "2001:db8::10", ""),
                ("611", "1512", "::", "CAP_NET_BIND_SERVICE"),
                ("1511", "612", None, "CAP_NET_BIND_SERVICE"), ("none", "1512", "::1", "")):
            with self.subTest(adc_port=adc_port, adcs_port=adcs_port, ipv6=ipv6), \
                 patch.object(self.mod, "hub_identity", return_value=(1000, 1000)), \
                 patch.object(self.mod, "run", return_value=SimpleNamespace(stdout="")), \
                 patch.object(self.mod, "read_owned", return_value=b"Existing hub\n"), \
                 patch.object(self.mod, "publish") as publish:
                hub = self.mod.HubEndpoint("hub.example", "198.51.100.10", "192.0.2.10", adcs_port,
                                           "/tls/chain.pem", "/tls/key.pem", adc_port, ipv6)
                self.mod.install_hub(hub, "dc24h", "dc24h_hub", "localhost", "3306", "/run/mysqld/mysqld.sock")
                config, unit = (item.args[1].decode() for item in publish.call_args_list)
                addresses = ["192.0.2.10"]
                if ipv6:
                    addresses.append(f"[{ipv6}]")
                plain = ["listen = none"] if adc_port == "none" else [f"listen = {a}:{adc_port}" for a in addresses]
                secure = [f"adcs_listen = {a}:{adcs_port}" for a in addresses]
                self.assertEqual(config.split("\n\n", 1)[0].splitlines(), ["[network]", *plain, *secure])
                ini = ConfigParser(strict=False)
                ini.read_string(config)
                self.assertEqual(ini["authentication"]["require_tls"], "on")
                self.assertEqual(publish.call_args_list[1].args[0].name, "dc24h.eu.service")
                self.assertEqual(ini["tls"]["certificate"], "/run/dc24h-stage3-api/adcs-chain.pem")
                enabled = "yes" if capability else "no"
                self.assertIn(f"Environment=DC24H_HUB_BIND_LOW_PORT={enabled}\n", unit)
                limits = next(line for line in unit.splitlines() if line.startswith("CapabilityBoundingSet="))
                self.assertEqual("CAP_NET_BIND_SERVICE" in limits, bool(capability))

    def test_selected_home_uses_the_same_paths_in_hub_config_and_unit(self):
        home = "/home/services/dc24h"
        hub = self.mod.HubEndpoint("hub.example", "198.51.100.10", "192.0.2.10", "1512",
                                   "/tls/chain.pem", "/tls/key.pem", "1511")
        with patch.object(self.mod, "hub_identity", return_value=(1000, 1000)), \
             patch.object(self.mod, "run", return_value=SimpleNamespace(stdout="")) as run, \
             patch.object(self.mod, "read_owned", return_value=None), \
             patch.object(self.mod, "publish") as publish:
            self.mod.install_hub(hub, "dc24h", "dc24h_hub", "localhost", "3306",
                                 "/run/mysqld/mysqld.sock", hub_home=home, hub_name="Polska")
        motd, profile_file, hublist_file, config, unit = publish.call_args_list
        self.assertEqual(motd.args, (Path(home) / "hub/motd", b"", 0o644))
        self.assertEqual(profile_file.args,
                         (Path(home) / "hub/state/hub-profile.ini", b"name=Polska\ndescription=Direct Connect hub\ntopic=\n"))
        self.assertEqual(hublist_file.args[0], Path(home) / "hub/state/hublist.ini")
        self.assertIn(b"enabled = off", hublist_file.args[1])
        self.assertIn(b"address = adcs://hub.example:1512", hublist_file.args[1])
        self.assertEqual(config.args[0], Path(home) / "hub/dc24h.ini")
        self.assertIn(b"motd_file = motd", config.args[1])
        self.assertIn(f"profile_file = {home}/hub/state/hub-profile.ini".encode(), config.args[1])
        self.assertIn(f"settings_file = {home}/hub/state/hublist.ini".encode(), config.args[1])
        self.assertIn(f"token_file = {home}/hub/state/api.token".encode(), config.args[1])
        rendered = unit.args[1].decode()
        self.assertIn(f"Environment=DC24H_HUB_HOME={home}\n", rendered)
        self.assertIn(f"EnvironmentFile={home}/webadmin/private/stage4-activation.env\n", rendered)
        self.assertIn(f"ReadWritePaths={home}/hub/state {home}/webadmin/auth {home}/webadmin/mail\n", rendered)
        self.assertIn(f"ProtectHome=tmpfs\nBindPaths={home}\n", rendered)
        self.assertIn(str(config.args[0]), run.call_args_list[-2].args)

    def test_existing_hub_name_is_migrated_to_the_profile(self):
        home = "/var/lib/dc24h.eu/test"
        hub = self.mod.HubEndpoint("hub.example", "198.51.100.10", "192.0.2.10", "1512",
                                   f"{home}/ssl/hub/current/fullchain.pem", f"{home}/ssl/hub/current/privkey.pem", "1511")
        with patch.object(self.mod, "hub_identity", return_value=(1000, 1000)), \
             patch.object(self.mod, "run", return_value=SimpleNamespace(stdout="")), \
             patch.object(self.mod, "read_owned", side_effect=[b"MOTD:\n   Welcome\n", None, "Europa Północ\n".encode(), None]), \
             patch.object(self.mod, "publish") as publish:
            self.mod.install_hub(hub, "dc24h", "dc24h_hub", "localhost", "3306",
                                 "/run/mysqld/mysqld.sock", hub_home=home, hub_name="Polska")
        profile = next(call.args[1] for call in publish.call_args_list if call.args[0].name == "hub-profile.ini")
        self.assertTrue(profile.startswith("name=Europa Północ\n".encode()))
        motd = next(call.args[1] for call in publish.call_args_list if call.args[0].name == "motd")
        self.assertEqual(motd, b"MOTD:\n   Welcome\n")
        unit = publish.call_args_list[-1].args[1].decode()
        self.assertIn("Environment=DC24H_MANAGED_CERTIFICATES=yes\n", unit)
        self.assertIn(f"LoadCredential=adcs-key.pem:{hub.private_key}\n", unit)
        self.assertIn(f" {home}/ssl\n", unit)

    def test_preflight_probes_both_ports_on_ipv4_and_ipv6(self):
        web = self.mod.Endpoint("web.example", "198.51.100.10", "192.0.2.10", "7178", "/chain", "/key")
        hub = self.mod.HubEndpoint("hub.example", web.public_ipv4, web.bind_ipv4,
                                   "1512", "/chain", "/key", "1511", "2001:db8::10")
        socket = self.mod.socket
        with patch.object(self.mod, "assigned_ipv4_addresses", return_value=[web.bind_ipv4]), \
             patch.object(self.mod, "assigned_ipv6_addresses", return_value=[hub.bind_ipv6]), \
             patch.object(self.mod, "run", return_value=SimpleNamespace(stdout=b"DNS:hub.example")), \
             patch.object(socket, "socket") as socket_factory:
            probe = socket_factory.return_value.__enter__.return_value
            self.mod.verify_endpoints(web, hub)
            self.assertEqual(socket_factory.call_args_list,
                             [call(socket.AF_INET, socket.SOCK_STREAM)] * 3 +
                             [call(socket.AF_INET6, socket.SOCK_STREAM)] * 2)
            self.assertEqual(probe.setsockopt.call_args_list, [call(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)] * 2)
            self.assertEqual(probe.bind.call_args_list, [
                call((web.bind_ipv4, 7178)), call((hub.bind_ipv4, 1512)), call((hub.bind_ipv4, 1511)),
                call((hub.bind_ipv6, 1512)), call((hub.bind_ipv6, 1511)),
            ])
            probe.bind.side_effect = [None, None, None, None, OSError()]
            with self.assertRaisesRegex(self.mod.InstallationError, r"ADC listener \[2001:db8::10\]:1511 is unavailable"):
                self.mod.verify_endpoints(web, hub)

    def test_auto_ipv6_prefers_the_route_source_and_allows_ipv4_only_hosts(self):
        with patch.object(self.mod, "assigned_ipv6_addresses",
                          return_value=["2001:db8::1", "2001:db8::2"]) as addresses, \
             patch.object(self.mod, "route_source_address", return_value="2001:db8::2") as route_source:
            self.assertEqual(self.mod.resolve_bind_ipv6("auto"), "2001:db8::2")
            addresses.assert_called_once_with("scope", "global", "up", "-tentative", "-dadfailed",
                                              "-deprecated", "-temporary")
            route_source.return_value = None
            self.assertEqual(self.mod.resolve_bind_ipv6("auto"), "2001:db8::1")
            addresses.return_value = []
            self.assertIsNone(self.mod.resolve_bind_ipv6("auto"))

    def test_invalid_ipv6_bind_addresses(self):
        for value in ("127.0.0.1", "::ffff:192.0.2.1", "fe80::1%eth0", "fe80::1", "ff02::1", "[::1]", "hub.example"):
            with self.subTest(value=value), self.assertRaisesRegex(self.mod.InstallationError, "HUB_BIND_IPV6"):
                self.mod.resolve_bind_ipv6(value)

    def test_wan_bind_auto_and_wildcard_resolve_to_wan_ipv4(self):
        original_assigned = self.mod.assigned_ipv4_addresses
        try:
            self.mod.assigned_ipv4_addresses = lambda: ["127.0.0.1", "51.255.80.233"]
            for raw in ("auto", "wan", "0.0.0.0", ""):
                resolved = self.mod.resolve_bind_ipv4(raw, "51.255.80.233", "WEBADMIN_BIND_IPV4")
                self.assertEqual(resolved, "51.255.80.233")
            self.assertEqual(self.mod.detect_wan_ipv4("51.255.80.233"), "51.255.80.233")
        finally:
            self.mod.assigned_ipv4_addresses = original_assigned


if __name__ == "__main__":
    unittest.main()
