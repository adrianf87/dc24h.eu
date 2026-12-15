#!/usr/bin/env bash
# Stage IV: destructive fixtures run only in freshly provisioned KVM guests.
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
test "$(stat -c '%u:%a:%F' /run/dc24h-debian-stage4)" = '0:444:regular file'
test "$(cat /run/dc24h-debian-stage4)" = "$SOURCE_SHA"
test -z "${GITHUB_ACTIONS:-}" && test -z "${RUNNER_ENVIRONMENT:-}"
export CI=true CMAKE_BUILD_PARALLEL_LEVEL="$(nproc)" CTEST_PARALLEL_LEVEL="$(nproc)"
work="$HOME/stage4-private"
build="$HOME/stage2-build"
mkdir -p "$work/reports"
# Use the known Release build/test suite first, then explicitly qualify the
# privileged fixtures, including the rollback deferred by Stage II.
bash .github/scripts/debian-vm-stage2.sh release "$SOURCE_SHA" "$expected_version" "$expected_vcpus"
export PATH="$HOME/node24/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export DC24H_DEBIAN_STAGE4=1 DC24H_VM_REPORT_DIR="$work/reports"
test "$(node -p 'process.versions.node.split(".")[0]')" = 24
sudo -n true
# Refuse an existing installation or package manager fixture before any
# privileged operation. The guest is destroyed by the host trap.
for name in dc24h dc24h-twilight; do
  if getent passwd "$name" >/dev/null; then echo "Existing service account: $name" >&2; exit 1; fi
  test ! -e "/etc/systemd/system/$name.service"
done
test ! -e /etc/dc24h
test ! -e /usr/local/lib/dc24h
test ! -e /usr/local/share/dc24h/stage4

# Existing root-only systemd sandbox path, with mandatory live manager.
sudo -n env DC24H_REQUIRE_SYSTEMD_HOST=1 \
  "$build/systemd_sandbox_tests" "$build/dc24h" \
  "$PWD/config/dc24h.service.example" "$PWD/config/dc24h.sysusers.example" --require-systemd-host
sudo -n systemctl disable --now certbot.timer
sudo -n env DC24H_DEBIAN_STAGE4=1 "SOURCE_SHA=$SOURCE_SHA" \
  "$build/tls_renewal_systemd_tests" "$PWD"

ctest --test-dir "$build" --parallel "$(nproc)" --no-tests=error --output-on-failure \
  -R '^beta\.05\.stage4\.rollback$' --output-junit "$work/rollback.xml"
python3 - "$work/rollback.xml" <<'PY'
import sys
import xml.etree.ElementTree as ET
cases = ET.parse(sys.argv[1]).getroot().findall(".//testcase")
if len(cases) != 1 or cases[0].get("name") != "beta.05.stage4.rollback" or any(
    cases[0].find(tag) is not None for tag in ("skipped", "failure", "error")
) or cases[0].get("status") in {"notrun", "disabled"}:
    sys.exit("Required rollback did not execute successfully")
PY
# Build the pinned historical fixture using the same native compiler.
previous_sha=5cd7b571fd974cbb7d59d8e4478185ff819e248a
historical="$HOME/beta05-source"
previous="$HOME/beta05-build"
git worktree add --detach "$historical" "$previous_sha"
test "$(git -C "$historical" rev-parse HEAD)" = "$previous_sha"
cmake -S "$historical" -B "$previous" -DCMAKE_BUILD_TYPE=Release
cmake --build "$previous" --parallel "$(nproc)" \
  --target dc24h dc24h-account-admin account_webadmin_tests

# Authenticated HTTPS recovery also launches a real Chromium WebAuthn client
# (including the historical rollback fixture). Provision the pinned browser
# and native guest libraries BEFORE any of these fixtures, not after them.
(
  cd webadmin
  npx playwright install --with-deps chromium
  timeout 60s node --input-type=module <<'JS'
import assert from "node:assert/strict";
import { chromium } from "@playwright/test";
const browser = await chromium.launch({ headless: true });
try {
  const page = await browser.newPage();
  await page.setContent("<title>Debian Chromium preflight</title>");
  assert.equal(await page.title(), "Debian Chromium preflight");
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", { options: {
    protocol: "ctap2", transport: "internal", hasResidentKey: true,
    hasUserVerification: true, isUserVerified: true,
  } });
  console.log("PASS Chromium launch and virtual WebAuthn authenticator preflight");
} finally {
  await browser.close();
}
JS
)

# Each fixture keeps its original negative assertions and workload budget.
# Use the separate Debian authorization; do not set hosted Ubuntu variables.
(
  umask 022
  echo "Stage IV: current authenticated HTTPS and WebAuthn recovery"
  "$build/beta06_authenticated_api_process_tests" "$PWD" "$build/dc24h" \
    "$build/account_webadmin_tests" "$build/dc24h-account-admin"
  echo "PASS Stage IV current authenticated HTTPS and WebAuthn recovery"
  echo "Stage IV: pinned historical executable rollback"
  "$build/beta06_previous_version_rollback" "$PWD" "$build/dc24h" \
    "$previous/dc24h" "$historical"
  echo "PASS Stage IV pinned historical executable rollback"
  echo "Stage IV: dpkg upgrade/downgrade and historical systemd maintenance"
  "$build/beta07_dpkg_process_tests" "$PWD" "$build/dc24h" \
    "$previous/dc24h" "$historical" "$build/dc24h-account-admin" \
    "$previous/dc24h-account-admin" "$build/account_webadmin_tests"
  echo "PASS Stage IV dpkg upgrade/downgrade and historical systemd maintenance"
  echo "Stage IV: two-package migration and systemd rollback"
  "$build/dc24h_stage4_migration_process_tests" "$PWD" "$build/dc24h" \
    "$previous/dc24h" "$historical" "$build/dc24h-account-admin" "$previous/dc24h-account-admin"
  echo "PASS Stage IV two-package migration and systemd rollback"
)

(
  cd webadmin
  npm run build
  npm run build:remote:ci
  npm run build:public:ci
  npm run build:stage4-init
  node --import tsx --test --test-concurrency="$(nproc)" \
    tests/beta09-audit-continuity.test.ts tests/beta09-private-dirfd.test.ts \
    tests/remote-audit.test.ts tests/remote-incident-journal.test.ts \
    tests/remote-observability.test.ts tests/remote-security-monitor.test.ts \
    tests/remote-status-response.test.ts tests/remote-gateway-auth.test.ts
  fault_mount=$(mktemp -d "$work/fault.XXXXXXXX")
  cleanup_fault() {
    if mountpoint -q "$fault_mount"; then sudo -n umount "$fault_mount"; fi
    rmdir "$fault_mount"
  }
  trap cleanup_fault EXIT
  sudo -n mount -t tmpfs -o size=4m,nosuid,nodev,noexec,mode=0700 tmpfs "$fault_mount"
  sudo -n chown "$(id -u):$(id -g)" "$fault_mount"
  printf 'dc24h-beta09-disposable\n' > "$fault_mount/.dc24h-beta09-disposable"
  python3 ../scripts/beta09_fail_fsync.py "$work/fsync-fault.so"
  export DC24H_BETA09_DISPOSABLE_TMPFS="$fault_mount" DC24H_BETA09_FSYNC_SHIM="$work/fsync-fault.so"
  node --import tsx --test --test-concurrency="$(nproc)" --test-reporter=tap \
    tests/beta09-storage-fault.test.ts | tee "$work/storage.tap"
  cleanup_fault
  trap - EXIT
  npx playwright test tests/public-stage4.spec.ts --workers="$(nproc)"
)

# Native packaged installation and actual disposable MariaDB fixture.
# Run last: the package creates service users and system paths in the guest.
# No Ubuntu-specific AppArmor exception is requested.
sudo -n env "PATH=$PATH" python3 scripts/stage4_install.py "$HOME/node24" "$build" 7178
sudo -n env "PATH=$PATH" python3 scripts/stage4_test_database.py 7178
ctest --test-dir "$build" --parallel "$(nproc)" --no-tests=error --output-on-failure \
  -R '^beta\.04\.stage4\.msmtp$'

python3 - "$work" "$SOURCE_SHA" "$VERSION_ID" "$expected_vcpus" "$previous_sha" <<'PY'
import json
import pathlib
import platform
import re
import sys

work, sha, version, jobs, prior = sys.argv[1:]
work = pathlib.Path(work)
tap = (work / "storage.tap").read_text()
counts = {}
for key in ("tests", "pass", "fail", "skipped", "cancelled", "todo"):
    matches = re.findall(rf"(?m)^# {key} (\d+)\s*$", tap)
    if not matches:
        sys.exit(f"Missing storage test statistic: {key}")
    counts[key] = int(matches[-1])
if counts["tests"] != 4 or counts["pass"] != 4 or any(counts[k] for k in ("fail", "skipped", "cancelled", "todo")):
    sys.exit("Storage fault suite incomplete")
summary = {
    "schema": 1, "scope": "stage4-security-recovery", "mode": "security",
    "source_sha": sha, "guest_os": "debian", "guest_version": version,
    "guest_kernel": platform.release(), "architecture": platform.machine(),
    "virtualization": "kvm", "guest_vcpus": int(jobs), "historical_source_sha": prior,
    "storage_faults": counts,
    "passed_checks": ["live-systemd-sandbox", "persistent-systemd-timer", "matched-release-ctest",
                      "explicit-rollback", "authenticated-https", "historical-rollback",
                      "dpkg-rollback", "package-name-migration", "private-storage-faults",
                      "webadmin-public-browser", "native-installer", "disposable-mariadb",
                      "smtp-loopback"],
    "production_qualification": False, "ubuntu_endurance_baseline_claim": False,
}
(pathlib.Path.home() / "stage4-summary.json").write_text(json.dumps(summary, indent=2) + "\n")
print(json.dumps(summary, sort_keys=True))
PY
