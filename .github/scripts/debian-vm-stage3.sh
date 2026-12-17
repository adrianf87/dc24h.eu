#!/usr/bin/env bash
# Stage III: disposable guest service and WebAdmin integration; no production access.
set -Eeuo pipefail
umask 077
export SOURCE_SHA=$1
expected_version=$2
expected_vcpus=$3
. /etc/os-release
test "$ID" = debian && test "$VERSION_ID" = "$expected_version"
test "$(systemd-detect-virt)" = kvm
test "$(ps -p 1 -o comm=)" = systemd
test "$(id -u)" != 0
test "$(git rev-parse HEAD)" = "$SOURCE_SHA"
test "$(nproc)" = "$expected_vcpus"
jobs=$(nproc)
export CI=true CMAKE_BUILD_PARALLEL_LEVEL="$jobs" CTEST_PARALLEL_LEVEL="$jobs"
work="$HOME/stage3-private"
build="$HOME/stage2-build"
mkdir -p "$work"
# Reuse the qualified Release suite for mandatory MariaDB, Apache,
# ADC/ADCS, IPv4/IPv6, ncdc and TLS process fixtures on this exact guest.
bash .github/scripts/debian-vm-stage2.sh release "$SOURCE_SHA" "$expected_version" "$expected_vcpus"
# Debian non-login SSH shells may omit the system administration directories.
# Use the actual Debian executables; do not modify sudo or system-wide PATH.
export PATH="$HOME/node24/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
test "$(node -p 'process.versions.node.split(".")[0]')" = 24
test -x "$build/dc24h"
test -x "$build/tls_renewal_acme_tests"
test -x "$build/stage4_private_recovery_drill"
for tool in mariadbd apache2 ncdc msmtp certbot pebble ip; do
  resolved=$(command -v "$tool") || { echo "Missing native integration tool: $tool (PATH=$PATH)" >&2; exit 1; }
  test -x "$resolved"
  printf 'Native integration tool: %s -> %s\n' "$tool" "$resolved"
done
dpkg-query -W mariadb-server apache2 ncdc msmtp certbot pebble
# The ACME fixture itself requires root and fresh private mount/network
# namespaces. It verifies loopback-only networking, not a public CA.
# The separate hosted-Ubuntu-only persistent systemd timer test is Stage IV.
sudo -n systemctl disable --now certbot.timer
# The disposable Apache document root must be traversable by its worker.
# Private keys and state are protected explicitly by the ACME fixture.
(
  umask 022
  sudo -n unshare --mount --net --propagation private -- \
    "$build/tls_renewal_acme_tests" "$PWD" "$build/dc24h" "$(command -v pebble)"
)

# Use the same WebAdmin build commands and production audit as native CI.
(
  cd webadmin
  npm run build
  npm run build:remote:ci
  npm run build:public:ci
  npm run build:enrollment:ci
  npm run build:stage4-init
  node --import tsx --test --test-concurrency="$jobs" --test-reporter=tap tests/*.test.ts | tee "$work/node.tap"
  npm audit --omit=dev --audit-level=high
  npm audit --audit-level=high
  # Playwright's pinned package selects the correct guest dependencies and browser.
  npx playwright install --with-deps chromium
  DC24H_STAGE4_RECOVERY="$build/stage4_private_recovery_drill" \
    PLAYWRIGHT_JSON_OUTPUT_FILE="$work/playwright.json" \
    npm run test:e2e -- --workers="$jobs" --reporter=list,json
  npm run test:integration -- "$build/dc24h"
  # Server build variants append .mjs files to dist after the static
  # release manifest was generated. Rebuild the static-only Vite output
  # from this exact checkout before the strict installation test.
  (umask 022; npm run build; npm run test:static-preview)
)

# MariaDB-optional build is also exercised by the existing native Ubuntu CI.
no_db="$HOME/stage3-no-database"
cmake -S . -B "$no_db" -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON \
  -DDC24H_ENABLE_DATABASE=OFF -DCMAKE_IGNORE_PATH=/usr/include/mariadb
cmake --build "$no_db" --parallel "$(nproc)" --target dc24h database_disabled_tests
ctest --test-dir "$no_db" --parallel "$(nproc)" --output-on-failure --no-tests=error \
  -R '^database\.disabled$'

# Only sanitized outcome counts are exported, not logs, credentials,
# browser traces, test fixtures or database contents.
python3 - "$work" "$SOURCE_SHA" "$VERSION_ID" "$jobs" <<'PY'
import json
import pathlib
import platform
import re
import subprocess
import sys

work, sha, version, jobs = sys.argv[1:]
work = pathlib.Path(work)
home = pathlib.Path.home()
release = json.loads((home / "stage2-summary.json").read_text())
for key, value in {"source_sha": sha, "guest_version": version, "mode": "release",
                   "guest_vcpus": int(jobs), "virtualization": "kvm"}.items():
    if release.get(key) != value:
        sys.exit(f"Release evidence identity mismatch: {key}")
if release.get("failed") != 0 or release.get("registered", 0) < 250:
    sys.exit("Incomplete Release suite")
tap = (work / "node.tap").read_text()
counts = {}
for key in ("tests", "pass", "fail", "skipped", "cancelled", "todo"):
    matches = re.findall(rf"(?m)^# {key} (\d+)\s*$", tap)
    if not matches:
        sys.exit(f"Missing Node TAP statistic: {key}")
    counts[key] = int(matches[-1])
if not counts["tests"] or not counts["pass"] or counts["fail"] or counts["cancelled"]:
    sys.exit("Node test suite incomplete")
stats = json.loads((work / "playwright.json").read_text())["stats"]
if not stats.get("expected") or stats.get("unexpected") != 0 or stats.get("flaky") != 0:
    sys.exit("Playwright suite incomplete or flaky")
summary = {
    "schema": 1, "scope": "stage3-integration", "mode": "integration",
    "source_sha": sha, "guest_os": "debian", "guest_version": version,
    "guest_kernel": platform.release(), "architecture": platform.machine(),
    "virtualization": "kvm", "guest_vcpus": int(jobs),
    "release_ctest": {key: release[key] for key in ("registered", "passed", "failed", "skipped")},
    "node_tests": counts,
    "playwright": {key: stats[key] for key in ("expected", "unexpected", "flaky", "skipped")},
    "node_version": subprocess.check_output(["node", "--version"], text=True).strip(),
    "webadmin_builds": ["standard", "remote", "public", "enrollment", "stage4-init"],
    "passed_checks": ["npm-production-audit", "npm-full-audit", "webadmin-live-hub",
                      "apache-installed-static-preview", "private-acme-renewal", "database-disabled"],
    "live_systemd_timer_qualification": False, "external_public_adcs_qualification": False,
}
(home / "stage3-summary.json").write_text(json.dumps(summary, indent=2) + "\n")
print(json.dumps(summary, sort_keys=True))
PY
