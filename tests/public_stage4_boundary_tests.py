"""Offline Stage IV design boundary regressions; no network, root or host changes."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
FQDN = "server-747585786.dc24h.eu"
ORIGIN = f"https://{FQDN}:7278"


class PublicStageIVBoundaryTests(unittest.TestCase):
    def test_new_gateway_is_dedicated_loopback_only_with_startup_gate(self):
        main = (ROOT / "webadmin/server/public-main.ts").read_text(encoding="utf-8")
        handler = (ROOT / "webadmin/server/public-gateway.ts").read_text(encoding="utf-8")
        self.assertIn('app.listen(4278, "127.0.0.1"', main)
        self.assertIn("OWNER_WEBADMIN_PUBLIC_ACTIVATION_GO", main)
        self.assertIn('const internalHost = "127.0.0.1:4278"', handler)
        self.assertIn('const prefix = "/stage4/v1/"', handler)
        self.assertNotIn('import { remoteGateway }', main)

    def test_public_apache_example_pins_exact_origin_and_only_public_routes(self):
        apache = (ROOT / "config/apache2-webadmin-public.conf.example").read_text(
            encoding="utf-8"
        )
        for required in (
            "Listen 7278", "ServerName server-747585786.dc24h.eu",
            "SSLEngine On", "SSLStrictSNIVHostCheck On",
            "letsencrypt/live/server-747585786.dc24h.eu/fullchain.pem",
            "http://127.0.0.1:4278", "ProxyAddHeaders Off",
            "RequestHeader unset Authorization", "RequestHeader unset X-DC24H-Admin-Grant",
            'DocumentRoot "/usr/local/share/dc24h/stage4"',
        ):
            with self.subTest(required=required):
                self.assertIn(required, apache)
        self.assertNotIn("51.255.80.233", apache)
        self.assertNotIn("ProxyPass /admin-api", apache)
        self.assertNotIn("ProxyPass /remote", apache)

    def test_public_shell_contains_no_privileged_tokens_or_private_gateway(self):
        client = (ROOT / "webadmin/public-stage4/panel.js").read_text(encoding="utf-8")
        html = (ROOT / "webadmin/public-stage4/index.html").read_text(encoding="utf-8")
        self.assertIn('const api = "/stage4/v1/"', client)
        self.assertIn('call("login/send"', client)
        self.assertIn('call("login/verify"', client)
        self.assertIn('id="email-code"', html)
        self.assertNotIn("navigator.credentials", client)
        self.assertNotIn("passkey", client.lower() + html.lower())
        for forbidden in ("/admin-api", "/remote/v1", "DC24H_API_TOKEN_FILE", "localStorage"):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, client + html)

    def test_owner_design_pins_separate_hub_and_webadmin_ports(self):
        for locale in ("us", "pl"):
            document = (ROOT / "doc" / locale / "PUBLIC_STAGE_IV_WEBADMIN_DESIGN.md").read_text(
                encoding="utf-8"
            )
            with self.subTest(locale=locale):
                self.assertIn(f"adcs://{FQDN}:1512", document)
                self.assertIn(ORIGIN, document)
                self.assertIn("62.171.156.32", document)
                self.assertIn("`OWNER WEBADMIN PUBLIC ACTIVATION GO`", document)
                self.assertNotIn("51.255.80.233", document)

    def test_email_sender_and_public_origin_are_fixed(self):
        document = (ROOT / "doc/us/PUBLIC_STAGE_IV_WEBADMIN_DESIGN.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("Exact browser/API Origin | `" + ORIGIN + "`", document)
        self.assertIn("Fixed sender | `admin@dc24h.eu` via local `msmtp -t`", document)
        self.assertIn("cookies do **not** isolate by TCP port", document)

    def test_mail_transport_has_operator_configured_sender_and_no_shell(self):
        mailer = (ROOT / "webadmin/server/public-msmtp.ts").read_text(encoding="utf-8")
        self.assertIn('spawn(binary, ["--file=" + mailConfiguration, "-t"]', mailer)
        self.assertIn('dedicatedMsmtpConfigReady()', mailer)
        self.assertIn('sender = "admin@dc24h.eu"', mailer)
        self.assertIn('!isSafeMailbox(sender)', mailer)
        self.assertIn('To: " + recipient', mailer)
        self.assertNotIn('odbiorca@gmail.com', mailer)
        gateway = (ROOT / "webadmin/server/public-gateway.ts").read_text(encoding="utf-8")
        self.assertIn('"login/send"', gateway)
        self.assertIn('"login/verify"', gateway)
        self.assertNotIn('"devices/revoke"', gateway)

    def test_existing_private_gateway_remains_local_only(self):
        gateway = (ROOT / "webadmin/server/remote-main.ts").read_text(encoding="utf-8")
        self.assertIn('throw new Error("Public remote gateway is disabled")', gateway)
        self.assertIn('app.listen(port, "127.0.0.1"', gateway)
        apache = (ROOT / "config/apache2-webadmin-remote.conf.example").read_text(
            encoding="utf-8"
        )
        self.assertIn("Listen 127.0.0.1:8443", apache)
        self.assertIn("<VirtualHost 127.0.0.1:8443>", apache)
        self.assertNotIn("Listen 7278", apache)

    def test_stage_iv_never_infers_production_activation(self):
        document = (ROOT / "doc/us/PUBLIC_STAGE_IV_WEBADMIN_DESIGN.md").read_text(
            encoding="utf-8"
        )
        for condition in (
            "reported operation does not imply final security acceptance",
            "`OWNER STAGE IV ACCEPTANCE`",
            "`OWNER MERGE GO`",
            "Do not remove those safety checks",
            "GitHub-hosted Ubuntu 22.04, 24.04 and 26.04",
            "no CI SSH or remote `sudo`",
        ):
            with self.subTest(condition=condition):
                self.assertIn(condition, document)

    def test_offline_account_enrollment_requires_mailbox_proof_and_denies_replacement(self):
        source = (ROOT / "webadmin/server/public-email-enrollment.ts").read_text(encoding="utf-8")
        cli = (ROOT / "webadmin/server/public-email-enroll-main.ts").read_text(encoding="utf-8")
        for required in ("verifyNamedPassword", "reauthorize", "readCode", "sendCode",
                         "timingSafeEqual", "publishPrivateLeafNoReplace", "O_EXCL"):
            self.assertIn(required, source)
        self.assertIn("STAGE4_EMAIL_ENROLLMENT_GO", cli)
        self.assertIn("stdin.setRawMode(true)", cli)
        self.assertNotIn("console.log", cli)
        self.assertNotIn("admin@dc24h.eu", source)  # Recipient is an operator choice.

    def test_serving_cpp_api_accepts_only_local_password_proof_and_role_discovery(self):
        code = (ROOT / "src/api/accounts.cpp").read_text(encoding="utf-8")
        main = (ROOT / "src/main.cpp").read_text(encoding="utf-8")
        self.assertIn("public_account_access_handler", code)
        self.assertIn('request.method == "POST" && request.target == "/api/v1/admin/access"', code)
        self.assertIn('request.method == "GET" && request.target == "/api/v1/management"', code)
        self.assertIn('return response(404, "{\\"error\\":\\"not_found\\"}")', code)
        self.assertRegex(main, r"\bdatabase_enabled\s*=\s*settings\.database\.enabled\s*;")
        self.assertRegex(main, r"\bdatabase_enabled\s*&&\s*stage4_private_auth\s*\?\s*"
                         r"dc24h::api::public_account_access_handler\(database_options\)\s*"
                         r":\s*dc24h::api::AccountHandler\{\}")
        self.assertIn("DC24H_STAGE4_PRIVATE_AUTH_ACK", main)

    def test_disabled_stage4_unit_has_no_baked_activation_or_public_node_listener(self):
        unit = (ROOT / "config/dc24h.eu.service.example").read_text(
            encoding="utf-8")
        supervisor = (ROOT / "src/service/main.cpp").read_text(encoding="utf-8")
        for required in ("EnvironmentFile=@WEBADMIN_CONFIG@/stage4-activation.env", "RuntimeDirectoryMode=0700",
                         "LoadCredential=stage4-runtime.json:", "NoNewPrivileges=true", "ProtectSystem=strict",
                         "ExecStart=/opt/dc24h/bin/dc24h-service"):
            self.assertIn(required, unit)
        self.assertNotIn("Environment=DC24H_API_TOKEN_FILE", unit)
        self.assertIn('"DC24H_STAGE4_BRIDGE_SOCKET=', supervisor)
        self.assertIn('unprivileged(web.uid, web.gid, {(install / "node24/bin/node")', supervisor)
        self.assertNotIn("Environment=DC24H_STAGE4_STARTUP_ACK=", unit)
        self.assertNotIn("ExecStart=/usr/bin/sudo", unit)

    def test_dedicated_bridge_keeps_hub_token_out_of_webadmin(self):
        bridge = (ROOT / "scripts/stage4_webadmin_bridge.py").read_text(encoding="utf-8")
        gateway = (ROOT / "webadmin/server/public-main.ts").read_text(encoding="utf-8")
        adapter = (ROOT / "webadmin/server/public-bridge-credentials.ts").read_text(encoding="utf-8")
        supervisor = (ROOT / "src/service/main.cpp").read_text(encoding="utf-8")
        self.assertIn("socket.SO_PEERCRED", bridge)
        self.assertIn("ROUTES =", bridge)
        self.assertIn('{"bridge", unprivileged(hub.uid, web.gid,', supervisor)
        self.assertIn('publicBridgeCredentials(process.env)', gateway)
        self.assertIn('env.DC24H_API_TOKEN_FILE', adapter)
        self.assertNotIn('credentials(process.env)', gateway)

    def test_stage_iv_ci_does_not_weaken_production_apparmor_reload(self):
        installer = (ROOT / "scripts/stage4_install.py").read_text(encoding="utf-8")
        workflow = (ROOT / ".github/workflows/public-stage4-design.yml").read_text(
            encoding="utf-8"
        )
        # sudo drops the runner identity unless the disposable CI job passes
        # both variables. Never grant this exception on the production VPS.
        self.assertIn('os.environ.get("GITHUB_ACTIONS") == "true"', installer)
        self.assertIn('os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"', installer)
        self.assertIn('["apparmor_parser", "-r", str(profile)]', installer)
        self.assertIn('sys.exit(1)', installer.split('["apparmor_parser", "-r", str(profile)]')[1])
        # The CI exception must short-circuit BEFORE the production host
        # profile directory or rule can be modified.
        self.assertLess(
            installer.index('os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"'),
            installer.index('"/etc/apparmor.d/local"')
        )
        self.assertIn('elif profile.is_file() and shutil.which("apparmor_parser"):', installer)
        self.assertIn('"GITHUB_ACTIONS=$GITHUB_ACTIONS"', workflow)
        self.assertIn('"RUNNER_ENVIRONMENT=$RUNNER_ENVIRONMENT"', workflow)

    def test_ubuntu_2604_disposable_mariadb_respects_apparmor_confinement(self):
        script = (ROOT / "scripts/stage4_test_database.py").read_text(encoding="utf-8")
        workflow = (ROOT / ".github/workflows/public-stage4-design.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn('os.environ.get("GITHUB_ACTIONS") == "true"', script)
        self.assertIn('os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"', script)
        self.assertIn('os_release.get("ID") == "ubuntu" and os_release.get("VERSION_ID") == "26.04"', script)
        self.assertIn('Path(f"/var/lib/mariadb/stage4-fixture-{fixture_nonce}")', script)
        self.assertIn('["setpriv", "--reuid=mysql", "--regid=mysql", "--init-groups"]', script)
        self.assertIn('mysql_user_arg = []', script)
        self.assertIn('Path(f"/run/mysqld/stage4-fixture-{fixture_nonce}.sock")', script)
        self.assertIn('["install", "-d", "-m", "0755", "-o", "mysql", "-g", "mysql", "/run/mysqld"]', script)
        self.assertIn('"mariadbd"', script)
        self.assertIn('"mariadb-install-db"', script)
        self.assertIn('lines[:20]', script)
        self.assertIn('lines[-25:]', script)
        self.assertNotIn('apparmor_parser', script)
        self.assertNotIn('aa-disable', script)
        self.assertNotIn('aa-complain', script)
        self.assertIn('"GITHUB_ACTIONS=$GITHUB_ACTIONS" "RUNNER_ENVIRONMENT=$RUNNER_ENVIRONMENT"', workflow)
        validator = (ROOT / "webadmin/server/stage4-bootstrap-config.ts").read_text(encoding="utf-8")
        self.assertIn('requireField("MARIADB_SOCKET", /^\\/run\\/', validator)

    def test_hosted_browser_install_skips_unscoped_apt_sources(self):
        for name in ("build.yml", "stage4-ubuntu-vm-validation.yml",
                     "public-stage4-design.yml"):
            workflow = (ROOT / ".github/workflows" / name).read_text(encoding="utf-8")
            with self.subTest(workflow=name):
                self.assertIn("npx playwright install chromium", workflow)
                self.assertNotIn("playwright install --with-deps", workflow)

    def test_stage_iii_apt_uses_only_signed_ubuntu_feed(self):
        workflow = (ROOT / ".github/workflows/public-stage3-qualification.yml").read_text(encoding="utf-8")
        installer = (ROOT / ".github/scripts/install-ci-deps.sh").read_text(encoding="utf-8")
        # All Stage III package installs share one signed Ubuntu-only helper,
        # excluding unrelated third-party feeds on the hosted image.
        self.assertGreaterEqual(workflow.count('bash .github/scripts/install-ci-deps.sh'), 2)
        self.assertNotIn('apt-get ', workflow)
        self.assertIn('Dir::Etc::sourcelist=${ubuntu_apt_source}', installer)
        self.assertIn('Dir::Etc::sourceparts=-', installer)
        self.assertIn('apt-get "${apt_network_options[@]}" -o APT::Update::Error-Mode=any update', installer)
        self.assertNotIn("--allow-unauthenticated", workflow)
        self.assertNotIn("--allow-unauthenticated", installer)

    def run_hosted_apt(self, work, source_text, codename, index_results):
        installer = (ROOT / ".github/scripts/install-ci-deps.sh").read_text(encoding="utf-8")
        (work / "os-release").write_text(f"ID=ubuntu\nVERSION_CODENAME={codename}\n", encoding="utf-8")
        source = work / "sources.list.d/ubuntu.sources"
        source.parent.mkdir()
        if source_text is not None:
            source.write_text(source_text, encoding="utf-8")
        script = work / "install.sh"
        script.write_text(installer.replace("/etc/os-release", str(work / "os-release"))
                          .replace("/etc/apt/sources.list", str(work / "sources.list")), encoding="utf-8")
        sudo = work / "sudo"
        sudo.write_text('#!/bin/sh\nshift\nexec "$@"\n', encoding="utf-8")
        sudo.chmod(0o700)
        apt = work / "apt-get"
        apt.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, sys\n"
            "from pathlib import Path\n"
            "history_file = Path(os.environ['APT_TEST_HISTORY'])\n"
            "history = json.loads(history_file.read_text()) if history_file.exists() else []\n"
            "args = sys.argv[1:]\n"
            "source = Path(next(arg.split('=', 1)[1] for arg in args if arg.startswith('Dir::Etc::sourcelist=')))\n"
            "kind = next(arg for arg in args if arg in ('indextargets', 'update', 'install'))\n"
            "history.append([kind, str(source), source.read_text(), args])\n"
            "history_file.write_text(json.dumps(history))\n"
            "if kind == 'indextargets':\n"
            "    assert args[-3:] == ['--no-release-info', '--format', '$(IDENTIFIER)']\n"
            "    position = sum(call[0] == kind for call in history) - 1\n"
            "    print(json.loads(os.environ['APT_TEST_INDEX_RESULTS'])[position])\n",
            encoding="utf-8")
        apt.chmod(0o700)
        history_file = work / "calls.json"
        result = subprocess.run(
            ["bash", str(script), "test-package"], capture_output=True, text=True, timeout=10,
            env={**os.environ, "PATH": str(work) + os.pathsep + os.environ["PATH"],
                 "GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
                 "APT_TEST_HISTORY": str(history_file), "APT_TEST_INDEX_RESULTS": json.dumps(index_results)},
        )
        history = json.loads(history_file.read_text(encoding="utf-8")) if history_file.exists() else []
        if source_text is None:
            self.assertFalse(source.exists())
        else:
            self.assertEqual(source.read_text(encoding="utf-8"), source_text)
        for _, scoped_source, _, args in history:
            self.assertFalse(Path(scoped_source).exists())
            self.assertIn("Dir::Etc::sourceparts=-", args)
        return result, history

    def test_hosted_apt_uses_https_for_update_and_install(self):
        with tempfile.TemporaryDirectory() as directory:
            original = ("Types: deb\nURIs: mirror+file:/etc/apt/apt-mirrors.txt http://us-east-1.ec2.archive.ubuntu.com/ubuntu/\n"
                        "Suites: noble noble-updates\nComponents: main universe\nSigned-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n"
                        "\nTypes: deb\nURIs: http://security.ubuntu.com/ubuntu\nSuites: noble-security\n"
                        "Components: main\nSigned-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n")
            result, calls = self.run_hosted_apt(Path(directory), original, "noble", ["Packages"])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual([call[0] for call in calls], ["indextargets", "update", "install"])
            probe, update, install = calls
            self.assertEqual(probe[1:3], update[1:3])
            self.assertEqual(update[1:3], install[1:3])
            self.assertIn("APT::Update::Error-Mode=any", update[3])
            self.assertNotIn("APT::Update::Error-Mode=any", install[3])
            self.assertEqual(install[3][-4:], ["install", "-y", "--no-install-recommends", "test-package"])
            self.assertEqual(update[2], original.replace("mirror+file:/etc/apt/apt-mirrors.txt", "https://archive.ubuntu.com/ubuntu/")
                             .replace("http://us-east-1.ec2.archive.ubuntu.com/ubuntu/", "https://archive.ubuntu.com/ubuntu/")
                             .replace("http://security.ubuntu.com/ubuntu", "https://security.ubuntu.com/ubuntu/"))

    def test_hosted_apt_recovers_missing_or_disabled_binary_sources(self):
        source = ("Types: deb\nURIs: https://archive.ubuntu.com/ubuntu/\nSuites: resolute\nComponents: main\n"
                  "Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\nEnabled: no\n")
        for original, targets in ((None, ["Packages"]), ("", ["Packages"]), (source, ["", "Packages"]),
                                  (source.replace("Types: deb", "Types: deb-src").replace("Enabled: no\n", ""),
                                   ["Sources", "Packages"])):
            with self.subTest(source=original), tempfile.TemporaryDirectory() as directory:
                result, calls = self.run_hosted_apt(Path(directory), original, "resolute", targets)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual([call[0] for call in calls], ["indextargets"] * len(targets) + ["update", "install"])
                probe, update, install = calls[-3:]
                self.assertEqual(probe[1:3], update[1:3])
                self.assertEqual(update[1:3], install[1:3])
                self.assertIn("APT::Update::Error-Mode=any", update[3])
                self.assertEqual(
                    update[2],
                    "Types: deb\nURIs: https://archive.ubuntu.com/ubuntu/\n"
                    "Suites: resolute resolute-updates resolute-backports resolute-security\n"
                    "Components: main restricted universe multiverse\n"
                    "Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n",
                )
                if len(targets) == 2:
                    self.assertNotEqual(calls[0][1], probe[1])

    def test_hosted_apt_refuses_installation_with_no_fallback_targets(self):
        with tempfile.TemporaryDirectory() as directory:
            result, calls = self.run_hosted_apt(Path(directory), None, "resolute", [""])
            self.assertEqual(result.returncode, 1)
            self.assertEqual([call[0] for call in calls], ["indextargets"])
            self.assertIn("Refusing package installation", result.stderr)

    def test_apt_refresh_retries_and_fails_closed(self):
        installer = (ROOT / ".github/scripts/install-ci-deps.sh").read_text(encoding="utf-8")
        # No real APT, sudo, network or sleep. Exercise the actual shell
        # installer with deterministic command results, including timeout 124.
        for updates, install_status, expected, calls in (
            ([0], 0, 0, ["update", "install"]),
            ([124, 0], 0, 0, ["update", "update", "install"]),
            ([100, 0], 0, 0, ["update", "update", "install"]),
            ([124, 124], 0, 124, ["update", "update"]),
            ([100, 124], 0, 124, ["update", "update"]),
            ([0], 100, 100, ["update", "install"]),
            ([0], 124, 124, ["update", "install"]),
        ):
            with self.subTest(updates=updates, install_status=install_status):
                with tempfile.TemporaryDirectory() as directory:
                    work = Path(directory)
                    script = work / "install.sh"
                    script.write_text(installer, encoding="utf-8")
                    (work / "sudo").write_text('#!/bin/sh\nshift\nexec "$@"\n', encoding="utf-8")
                    (work / "sleep").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                    (work / "apt-get").write_text(
                        "#!/usr/bin/env python3\n"
                        "import json, os, sys\nfrom pathlib import Path\n"
                        "state = Path(os.environ['APT_TEST_STATE'])\n"
                        "history = json.loads(state.read_text()) if state.exists() else []\n"
                        "args = sys.argv[1:]\n"
                        "kind = 'update' if args[-1] == 'update' else 'install'\n"
                        "history.append([kind, args])\n"
                        "state.write_text(json.dumps(history))\n"
                        "if kind == 'update':\n"
                        "    assert 'APT::Update::Error-Mode=any' in args\n"
                        "    sys.exit(json.loads(os.environ['APT_TEST_UPDATES'])[sum(row[0] == 'update' for row in history) - 1])\n"
                        "assert args[-4:] == ['install', '-y', '--no-install-recommends', 'test-package']\n"
                        "sys.exit(int(os.environ['APT_TEST_INSTALL_STATUS']))\n",
                        encoding="utf-8")
                    for command in ("sudo", "sleep", "apt-get"):
                        (work / command).chmod(0o700)
                    state = work / "calls.json"
                    result = subprocess.run(
                        ["bash", str(script), "test-package"], capture_output=True,
                        text=True, timeout=10,
                        env={**os.environ, "PATH": str(work) + os.pathsep + os.environ["PATH"],
                             "GITHUB_ACTIONS": "false", "RUNNER_ENVIRONMENT": "",
                             "APT_TEST_STATE": str(state), "APT_TEST_UPDATES": json.dumps(updates),
                             "APT_TEST_INSTALL_STATUS": str(install_status)})
                    self.assertEqual(result.returncode, expected, result.stderr)
                    history = json.loads(state.read_text(encoding="utf-8"))
                    self.assertEqual([row[0] for row in history], calls)
                    self.assertEqual(result.stdout, "")
                    if "install" not in calls:
                        self.assertIn("refusing package installation", result.stderr)


if __name__ == "__main__":
    unittest.main()
