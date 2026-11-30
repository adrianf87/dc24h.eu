#!/usr/bin/env python3
"""Unit tests for scripts/install_dc24h.py config-file loading, password generation and SSL SMTP."""
import importlib.util
import os
from pathlib import Path
import re
import stat
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


def load_installer():
    spec = importlib.util.spec_from_file_location("install_dc24h", ROOT / "scripts" / "install_dc24h.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class InstallConfigTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_installer()

    def test_generate_password_is_32_alnum_and_distinct(self):
        seen = set()
        for _ in range(25):
            pw = self.mod.generate_password(exclude=seen)
            self.assertEqual(len(pw), 32)
            self.assertRegex(pw, r"^[a-zA-Z0-9]{32}$")
            self.assertTrue(any(c.islower() for c in pw))
            self.assertTrue(any(c.isupper() for c in pw))
            self.assertTrue(any(c.isdigit() for c in pw))
            self.assertNotIn(pw, seen)
            seen.add(pw)

    def test_config_file_loading_ssl465_and_credentials_txt(self):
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
                    "WEBADMIN_BIND_IPV4=127.0.0.1",
                    "WEBADMIN_PORT=2741",
                    f"WEBADMIN_TLS_FULLCHAIN={fullchain}",
                    f"WEBADMIN_TLS_PRIVATE_KEY={privkey}",
                    "HUB_REUSE_WEBADMIN=true",
                    "HUB_BIND_IPV4=127.0.0.1",
                    "HUB_PORT=8615",
                    "MARIADB_HOST=127.0.0.1",
                    "MARIADB_PORT=3306",
                    "MARIADB_SOCKET=/run/mysqld/mysqld.sock",
                    "MARIADB_DATABASE=dc24heu_db",
                    "MARIADB_RESET_EXISTING=true",
                    "MARIADB_IMPORT_EXISTING_USERS=true",
                    "MARIADB_HUB_USER=dc24heu_user",
                    "MARIADB_HUB_PASSWORD=auto",
                    "MARIADB_ROOT_USER=root",
                    "MARIADB_ROOT_PASSWORD=",
                    "WEBADMIN_OWNER_LOGIN=Adrian1987",
                    "WEBADMIN_OWNER_EMAIL=admin@dc24h.eu",
                    "WEBADMIN_OWNER_PASSWORD=",
                    "HUB_OWNER_LOGIN=Adrian",
                    "HUB_OWNER_CID=",
                    "HUB_OWNER_PASSWORD=auto",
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
            self.assertEqual(settings["database"], "dc24heu_db")
            self.assertTrue(settings["reset_existing_db"])
            self.assertTrue(settings["import_existing_users"])

            creds = settings["credentials"]
            for key in ("webadmin_owner", "hub_owner", "hub_db"):
                self.assertEqual(len(creds[key]), 32)
                self.assertRegex(creds[key], r"^[a-zA-Z0-9]{32}$")
            self.assertEqual(len({creds["webadmin_owner"], creds["hub_owner"], creds["hub_db"], creds["smtp"]}), 4)
            self.assertTrue(all(settings["generated"].values()))

            meta = self.mod.release_metadata()
            saved = self.mod.write_credentials_file(
                settings["credentials_output"], meta, settings["web"], settings["hub"],
                settings["db_host"], settings["db_port"], settings["db_socket"],
                settings["database"], settings["hub_user"],
                settings["webadmin_owner"], settings["admin_email"],
                settings["hub_owner"], settings["hub_owner_cid"],
                creds, settings["generated"], settings["smtp"],
            )
            self.assertEqual(saved, str(creds_out))
            self.assertEqual(stat.S_IMODE(creds_out.lstat().st_mode), 0o600)
            body = creds_out.read_text(encoding="utf-8")
            self.assertIn(creds["webadmin_owner"], body)
            self.assertIn(creds["hub_owner"], body)
            self.assertIn(creds["hub_db"], body)
            self.assertIn("SSL/TLS (direct)", body)
            self.assertNotIn("ExistingSmtpMailboxPass99!", body)

            # Reject symlinks, unknown keys, colliding logins, and non-.txt output paths.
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
