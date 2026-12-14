#!/usr/bin/env python3
"""Bounded dc24h.eu source-identity preflight; NEVER a release GO.

This checks selected current user-facing/contract files against the approved
dc24h.eu naming and compatibility policy on the exact checked-out source SHA.
It does NOT verify GitHub CI runs, independently downloaded artifact ZIPs,
production installation, physical passkeys or OWNER release authorization.
"""

import argparse
import json
from pathlib import Path
import re
import subprocess


REPO = "adrianf87/dc24h.eu"
OLD_REPO = "adrianf87/dc24h.eu-high-starter"
BRAND = "dc24h.eu"
IMAGES = ("ubuntu-22.04", "ubuntu-24.04", "ubuntu-26.04")
SHA = re.compile(r"[0-9a-f]{40}\Z")
ACTIVE_DISPLAY = {
    "src/main.cpp": (BRAND,),
    "src/main/hub.cpp": (BRAND,),
    "src/adc/login/welcome.cpp": (
        'welcome_packet(message_field(profile, "Software", "dc24h.eu " + std::string(dc24h::version)))',
    ),
    "src/adc/user_list.cpp": ('emplace_back("NI").append(profile.name)', 'emplace_back("DE").append(profile.description)'),
    "include/dc24h/hub/profile.hpp": ('default_description = "Direct Connect hub"',),
    "include/dc24h/text/public_text.hpp": ('default_hub_name = "dc24h.eu"',),
    "languages/pl/messages.hpp": (BRAND,),
    "languages/us/messages.hpp": (BRAND,),
    "include/dc24h/chat/settings.hpp": (
        '#include "dc24h/version.hpp"',
        "default_welcome_message = dc24h::welcome_message;",
    ),
    "config/dc24h.ini.example": (BRAND, "welcome_message = Welcome <user-login> to <hub-name>"),
    "webadmin/index.html": (BRAND,),
    "webadmin/remote.html": (BRAND,),
    "webadmin/src/lib/branding.ts": (BRAND,),
    "webadmin/public-stage4/index.html": (BRAND,),
}
REPOSITORY_GUARD = f"github.repository == '{REPO}'"
EXPECTED_REPOSITORY_GUARDS = {
    "build.yml": (REPOSITORY_GUARD,) * 3,
    "beta07-codeql.yml": (REPOSITORY_GUARD,),
    "beta08-hardening.yml": (REPOSITORY_GUARD, REPOSITORY_GUARD),
    "beta09-stage4-storage.yml": (REPOSITORY_GUARD,),
    "stage4-ubuntu-vm-validation.yml": (REPOSITORY_GUARD,),
    "stage5-security-e2e.yml": (REPOSITORY_GUARD,),
}
WORKFLOWS = tuple(EXPECTED_REPOSITORY_GUARDS)
LEGACY_BRAND = re.compile(r"(?i)(?:dc24h\.eu[ -]high[ -]starter|\bhigh starter\b|dc24h\.eu-twilight)")


def read(root, relative):
    base = Path(root).resolve(strict=True)
    target = (base / relative).resolve(strict=True)
    try:
        target.relative_to(base)
    except ValueError:
        raise ValueError("Missing, unbounded or external identity source") from None
    if not target.is_file() or not 0 < target.stat().st_size <= 1024 * 1024:
        raise ValueError("Missing, unbounded or external identity source")
    return target.read_text(encoding="utf8")


def require(text, phrases, area):
    if not all(phrase in text for phrase in phrases):
        raise ValueError("Product identity or security contract regressed: " + area)


def check_ci_repository_guards(root):
    for workflow, expected in EXPECTED_REPOSITORY_GUARDS.items():
        content = read(root, ".github/workflows/" + workflow)
        guards = tuple(re.findall(r"(?m)^    if: (.*github\.repository.*)$", content))
        if guards != expected:
            raise ValueError(f"{workflow}: unexpected hosted CI repository or event guard")


def evaluate(root, sha, os_image):
    if (not isinstance(sha, str) or not SHA.fullmatch(sha) or sha == "0" * 40 or
            os_image not in IMAGES):
        raise ValueError("Exact source SHA and GitHub-hosted Ubuntu image required")
    for name, phrases in ACTIVE_DISPLAY.items():
        content = read(root, name)
        if LEGACY_BRAND.search(content):
            raise ValueError("Unreviewed legacy user-facing branding: " + name)
        require(content, phrases, name)
    require(read(root, "cmake/version.hpp.in"),
            ('std::string_view welcome_message = "Welcome <user-login> to <hub-name>";',),
            "ADC versioned welcome")
    # The visible version/banner and HTML metadata/title must *both* retain
    # the reviewed identity; a single remaining mention is not sufficient.
    if (read(root, "src/main.cpp").count(BRAND) != 1 or
            read(root, "src/main/hub.cpp").count(BRAND) != 1 or
            read(root, "webadmin/index.html").count(BRAND) != 2):
        raise ValueError("Incomplete C++ operator or WebAdmin page rebranding")
    for path in ("webadmin/src/App.tsx", "webadmin/src/remote/RemoteApp.tsx"):
        page = read(root, path)
        require(page, ("{PRODUCT_NAME}",), "WebAdmin brand")
        if LEGACY_BRAND.search(page):
            raise ValueError("Unreviewed legacy user-facing branding: " + path)
    require(read(root, "webadmin/src/languages/pl/index.ts"),
            ('footer: `Dla ${PRODUCT_NAME}`',), "PL WebAdmin footer")
    require(read(root, "webadmin/src/languages/us/index.ts"),
            ('footer: `Built for ${PRODUCT_NAME}`',), "EN WebAdmin footer")

    api = read(root, "src/api/server/status.cpp")
    status = read(root, "webadmin/src/lib/status.ts")
    require(api, (r'\"product_id\":\"dc24h\"', r'\"name\":\"dc24h.eu\"'), "C++ API identity")
    require(status, ('const PRODUCT_ID = "dc24h";', 'const STATUS_API_VERSION = "v1";',
                     'return root.api_version === STATUS_API_VERSION && hasProductIdentity(server);',
                     'return server.product_id === PRODUCT_ID && server.name === PRODUCT_NAME;'),
            "WebAdmin status identity")
    if status.count('!hasStatusIdentity(root, server)') != 2:
        raise ValueError("Both WebAdmin v1 status adapters must validate identity")

    webauthn = read(root, "webadmin/server/remote-webauthn.ts")
    require(webauthn, ('rpName: PRODUCT_NAME, rpID',
                       'parsed.hostname !== rpID',
                       'expectedOrigin: origin', 'expectedRPID: rpID'),
            "Passkey RP and Origin")
    if (webauthn.count("expectedOrigin: origin") != 2 or
            webauthn.count("expectedRPID: rpID") != 2 or
            read(root, "webadmin/server/remote-gateway.ts").count(
                "req.headers.origin !== options.origin") != 2):
        raise ValueError("An enrollment/login or remote gateway Origin/RP guard was removed")

    hub = read(root, "config/dc24h.service.example")
    require(hub, ("Conflicts=dc24h-twilight.service",
                  "AssertPathExists=/etc/dc24h/dc24h-unit-migration-approved",
                  "User=dc24h", "Group=dc24h",
                  "WorkingDirectory=/var/lib/dc24h",
                  "ExecStart=/usr/local/bin/dc24h "),
            "Guarded systemd migration example")
    if read(root, "config/apache2-webadmin-https.conf.example").count("ServerName dc24h.eu") != 2:
        raise ValueError("Preserved infrastructure hostname changed")
    require(read(root, "config/dc24h.sysusers.example"),
            ("u dc24h -",), "Preserved system user")

    package = json.loads(read(root, "webadmin/package.json"))
    lock = json.loads(read(root, "webadmin/package-lock.json"))
    if (package.get("name") != "dc24h-webadmin" or
            lock.get("name") != package["name"] or
            lock.get("packages", {}).get("", {}).get("name") != package["name"]):
        raise ValueError("WebAdmin npm manifest and lock name diverged")
    check_ci_repository_guards(root)

    readme = read(root, "README.md")
    require(readme, ("# " + BRAND, "High Starter v0.9.20-rc.1 pre-release",
                     "<summary>Beta</summary>", "<summary>Alpha</summary>",
                     "github.com/" + OLD_REPO),
            "Current branding plus historical source provenance")
    # Historical project names, stable protocol paths, service accounts,
    # MariaDB schema and public DNS are explicitly excluded from replacement.
    return {
        "schema": 1, "source_sha": sha, "os_image": os_image,
        "stage": "dc24h-rebrand-static-preflight",
        "active_display_files_checked": len(ACTIVE_DISPLAY),
        "github_workflows_checked": len(WORKFLOWS),
        "active_branding_and_api_name_strict": True,
        "passkey_origin_rpid_guards_present": True,
        "legacy_systemd_conflict_and_marker_present": True,
        "stable_dns_service_user_and_data_paths_preserved": True,
        "npm_and_repository_identity_checked": True,
        "historical_high_starter_provenance_retained": True,
        "complete_final_sha_github_ci_verified": False,
        "artifact_zips_independently_hashed": False,
        "stage_v_documentation_accepted": False,
        "owner_release_acceptance_recorded": False,
        "release_tag_or_production_deployment_authorized": False,
        "status": "NO-GO",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--sha", required=True)
    parser.add_argument("--os-image", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    actual = subprocess.check_output(
        ["git", "-C", str(args.root), "rev-parse", "HEAD"], timeout=10).decode().strip()
    if actual != args.sha:
        raise ValueError("Source tree does not match the exact GitHub checkout head")
    report = evaluate(args.root, args.sha, args.os_image)
    with args.output.open("x", encoding="utf8") as out:
        json.dump(report, out, sort_keys=True)
        out.write("\n")


if __name__ == "__main__":
    main()
