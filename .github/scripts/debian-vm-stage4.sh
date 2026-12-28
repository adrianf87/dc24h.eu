#!/usr/bin/env bash
# Stage IV: destructive fixtures run only in freshly provisioned KVM guests.
set -Eeuo pipefail
umask 077
export SOURCE_SHA=$1
expected_version=$2
expected_vcpus=$3
. /etc/os-release
test "$ID" = debian
test "$VERSION_ID" = "$expected_version"
test "$(systemd-detect-virt)" = kvm
test "$(ps -p 1 -o comm=)" = systemd
test "$(id -u)" != 0
test "$(git rev-parse HEAD)" = "$SOURCE_SHA"
test "$(nproc)" = "$expected_vcpus"
test "$(stat -c '%u:%g:%a:%F' /run/dc24h-debian-stage4)" = '0:0:444:regular file'
test "$(cat /run/dc24h-debian-stage4)" = "$SOURCE_SHA"
test -z "${GITHUB_ACTIONS:-}" && test -z "${RUNNER_ENVIRONMENT:-}"
. .github/scripts/debian-vm-evidence.sh
export CI=true CMAKE_BUILD_PARALLEL_LEVEL="$(nproc)" CTEST_PARALLEL_LEVEL="$(nproc)"
work="$HOME/stage4-private"
build="$HOME/stage2-build"
mkdir -p "$work/reports"
# Use the known Release build/test suite first, then explicitly qualify the
# privileged fixtures, including the rollback deferred by Stage II.
bash .github/scripts/debian-vm-stage2.sh release "$SOURCE_SHA" "$expected_version" "$expected_vcpus"
export PATH="$HOME/node24/bin:$HOME/stage2-tools/bin:$PATH:/usr/local/sbin:/usr/sbin:/sbin"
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

required_ctest() {
  local name=$1 expression=$2
  ctest --test-dir "$build" -R "$expression" --show-only=json-v1 > "$work/$name-selected.json"
  ctest --test-dir "$build" --parallel "$(nproc)" --no-tests=error --output-on-failure \
    -R "$expression" --output-junit "$work/$name.xml"
  "$build/beta_evidence" ci-ctest-selection --junit "$work/$name.xml" \
    --selection "$work/$name-selected.json" --output "$work/$name-summary.json"
  jq -e '.registered == 1 and .passed == 1' "$work/$name-summary.json" > /dev/null
}
required_ctest rollback '^beta\.05\.stage4\.rollback$'
# Stage V isolated network and security regressions. No production host.
required_ctest stage5-pin '^adcs\.keyprint\.ncdc$'
required_ctest stage5-endurance '^beta\.04\.stage4\.vm\.probe$'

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
bash .github/scripts/debian-vm-chromium.sh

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
  "${CXX:-c++}" -std=c++20 -shared -fPIC -O2 -Wall -Wextra ../scripts/beta09_fail_fsync.cpp -ldl -o "$work/fsync-fault.so"
  export DC24H_BETA09_DISPOSABLE_TMPFS="$fault_mount" DC24H_BETA09_FSYNC_SHIM="$work/fsync-fault.so"
  node --import tsx --test --test-concurrency="$(nproc)" --test-reporter=tap \
    tests/beta09-storage-fault.test.ts | tee "$work/storage.tap"
  cleanup_fault
  trap - EXIT
  node --import tsx --test --test-concurrency="$(nproc)" --test-reporter=tap \
    tests/public-email-code.test.ts tests/public-email-enrollment.test.ts \
    tests/public-email-gateway.test.ts tests/public-verified-email.test.ts \
    tests/public-backend.test.ts tests/stage4-public-read-api.test.ts \
    tests/status.test.ts tests/tls-renewal.test.ts \
    tests/public-dedicated-service.test.ts tests/stage4-apache-site.test.ts \
    | tee "$work/stage5-node.tap"
  PLAYWRIGHT_JSON_OUTPUT_FILE="$work/stage5-browser.json" \
    npx playwright test tests/public-stage4.spec.ts --workers="$(nproc)" --reporter=list,json
)

# Native packaged installation and actual disposable MariaDB fixture.
# Run last: the package creates service users and system paths in the guest.
# No Ubuntu-specific AppArmor exception is requested.
sudo -n env "PATH=$PATH" "$build/dc24h-install-support" stage4-install --source "$PWD" "$HOME/node24" "$build" 7178
sudo -n env "PATH=$PATH" "$build/stage4_test_database" 7178
ctest --test-dir "$build" --parallel "$(nproc)" --no-tests=error --output-on-failure \
  -R '^beta\.04\.stage4\.msmtp$'

storage=$(debian_tap_counts "$work/storage.tap")
node=$(debian_tap_counts "$work/stage5-node.tap")
browser=$(debian_browser_counts "$work/stage5-browser.json" false)
endurance=$(jq -e --arg sha "$SOURCE_SHA" --arg version "$VERSION_ID" \
  -f .github/scripts/debian-vm-endurance.jq "$work/reports/debian-kvm-adc-adcs-windows.json")
jq -en --arg sha "$SOURCE_SHA" --arg version "$VERSION_ID" --arg prior "$previous_sha" \
  --arg kernel "$(uname -r)" --arg architecture "$(uname -m)" --argjson jobs "$expected_vcpus" \
  --argjson storage "$storage" --argjson node "$node" --argjson browser "$browser" --argjson endurance "$endurance" '
  if $storage.tests != 4 or $storage.pass != 4 or $node.tests != $node.pass
  then error("Incomplete storage or Stage V Node results")
  else {schema: 1, scope: "stage4-security-recovery", mode: "security",
        stage5: {ncdc_certificate_pins: true, node_boundary: $node, browser: $browser,
                 endurance: $endurance, capacity_claim: false, production_approval: false},
        source_sha: $sha, guest_os: "debian", guest_version: $version, guest_kernel: $kernel,
        architecture: $architecture, virtualization: "kvm", guest_vcpus: $jobs, historical_source_sha: $prior,
        storage_faults: $storage,
        passed_checks: ["live-systemd-sandbox", "persistent-systemd-timer", "matched-release-ctest",
                        "explicit-rollback", "authenticated-https", "historical-rollback",
                        "dpkg-rollback", "package-name-migration", "private-storage-faults",
                        "webadmin-public-browser", "native-installer", "disposable-mariadb", "smtp-loopback"],
        production_qualification: false, ubuntu_endurance_baseline_claim: false}
  end
' | tee "$HOME/stage4-summary.json"
