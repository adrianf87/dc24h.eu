#!/usr/bin/env python3
"""Check Stage III display branding without widening protocol/security identity."""

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]


def source(relative):
    return (ROOT / relative).read_text(encoding="utf-8")


class TwilightStageThreeBrandingTests(unittest.TestCase):
    def test_operator_text_uses_canonical_product_name(self):
        main = source("src/main.cpp")
        self.assertIn('std::cout << "dc24h.eu "', main)
        self.assertIn('std::string("Starting dc24h.eu ")', main)
        for language in ("us", "pl"):
            help_text = source(f"languages/{language}/messages.hpp")
            self.assertIn("dc24h.eu", help_text)
            self.assertIn("dc24h [--language us|pl] --help | --version", help_text)

        for name in ("dc24h", "dc24h-control", "dc24h-remote-gateway"):
            unit = source(f"config/{name}.service.example")
            self.assertIn("Description=dc24h.eu", unit)

    def test_status_api_and_webadmin_agree_on_exact_owner_approved_name(self):
        # Explicit OWNER cutover: reject even the legacy name, without silently
        # broadening the accepted status-schema identity.
        self.assertIn(r'\"name\":\"dc24h.eu\"', source("src/api/server.cpp"))
        status = source("webadmin/src/lib/status.ts")
        self.assertIn(r'\"product_id\":\"dc24h\"', source("src/api/server.cpp"))
        self.assertIn('server.product_id === PRODUCT_ID && server.name === PRODUCT_NAME', status)
        self.assertEqual(status.count('!hasStatusIdentity(root, server)'), 2)
        self.assertIn("assert.throws(() => parseSnapshot(candidate)",
                      source("webadmin/tests/status.test.ts"))

    def test_dns_tls_origin_and_passkey_identity_unchanged(self):
        for name in ("apache2-webadmin-https.conf.example", "apache2-webadmin-https-proxy.conf.example"):
            apache = source(f"config/{name}")
            self.assertIn("ServerName dc24h.eu", apache)
            self.assertNotIn("ServerName dc24h.eu-twilight", apache)
        proxy = source("config/apache2-webadmin-https-proxy.conf.example")
        self.assertIn("https://dc24h.eu", proxy)
        passkeys = source("webadmin/server/remote-webauthn.ts")
        self.assertIn('rpName: PRODUCT_NAME, rpID', passkeys)
        self.assertIn("expectedOrigin: origin", passkeys)
        self.assertIn("expectedRPID: rpID", passkeys)
        self.assertNotIn('expectedRPID: PRODUCT_NAME', passkeys)

    def test_shared_adc_welcome_fixtures_match_runtime_version(self):
        self.assertIn("default_welcome_message = dc24h::welcome_message;", source("include/dc24h/chat/settings.hpp"))
        self.assertIn('welcome_message = "Welcome <user-login> to <hub-name>";',
                      source("cmake/version.hpp.in"))
        self.assertIn("welcome_message = Welcome <user-login> to <hub-name>",
                      source("config/dc24h.ini.example"))
        version = re.search(r'^set\(DC24H_VERSION "([^"]+)"\)$', source("CMakeLists.txt"), re.MULTILINE)
        self.assertIsNotNone(version)
        expected = f"IMSG Software:\\sdc24h.eu\\s{version.group(1)}".encode("ascii")
        self.assertIn(f"HUB_SOFTWARE = {expected!r}", source("tests/adc_process_test_peer.py"))
        for path in (
            "tests/user_session_process_tests.py",
            "tests/user_list_process_tests.py",
        ):
            self.assertIn(".read_welcome(", source(path), path)
        self.assertIn("->read_welcome(", source("tests/message_routing_process_tests.cpp"))
        self.assertIn("->read_welcome(", source("tests/private_chat_process_tests.cpp"))



if __name__ == "__main__":
    unittest.main()
