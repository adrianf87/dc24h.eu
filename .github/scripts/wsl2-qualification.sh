#!/usr/bin/env bash
set -Eeuo pipefail
test "$RUNNER_ENVIRONMENT" = github-hosted
test "$RUNNER_OS" = Windows
test "$GITHUB_ACTIONS" = true
test "$DC24H_WSL2_CI" = 1
test "$(id -u)" != 0
test "$(sudo -n id -u)" = 0
test "$(cat /proc/1/comm)" = systemd
uname -r | grep -qi 'microsoft.*wsl2'
. /etc/os-release
test "$ID" = ubuntu && test "$VERSION_ID" = "$UBUNTU_RELEASE"
test "$(git rev-parse HEAD)" = "$SOURCE_SHA"
test "$(stat -f -c %T .)" = ext2/ext3
if [[ "$1" == application || "$1" == stage3 ]]; then export DC24H_REQUIRE_SYSTEMD_HOST=1; fi
export DEBIAN_FRONTEND=noninteractive
export CXX=g++
native=(build-essential cmake python3 libutf8proc-dev libgcrypt20-dev libssl-dev libcurl4-openssl-dev libmaxminddb-dev libmariadb-dev)
integration=(mariadb-server apache2 openssl ncdc msmtp certbot pebble iproute2)
deps() { bash .github/scripts/install-ci-deps.sh "$@"; }
node_install() {
  local version="$1" work archive url
  work=$(mktemp -d "$RUNNER_TEMP/node.XXXXXXXX")
  archive="node-v$version-linux-x64.tar.xz"
  url="https://nodejs.org/dist/v$version"
  curl -fsSL --retry 3 "$url/$archive" -o "$work/$archive"
  curl -fsSL --retry 3 "$url/SHASUMS256.txt" -o "$work/SHASUMS256.txt"
  (cd "$work"; grep -E "^[a-f0-9]{64}  $archive$" SHASUMS256.txt | sha256sum -c -)
  tar -xJf "$work/$archive" -C "$RUNNER_TEMP"
  export PATH="$RUNNER_TEMP/node-v$version-linux-x64/bin:$PATH"
  node --version
  npm --version
  rm -rf "$work"
}
build() {
  cmake -S . -B "$1" -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON -DDC24H_REQUIRE_INTEGRATION_TESTS=ON
  cmake --build "$1" --parallel "$(nproc)"
}
python_policy() {
  python3 tests/project_checks.py
  python3 tests/project_language_policy_tests.py
  for test in public_stage4_boundary_tests.py stage4_vps_preflight_tests.py stage4_webadmin_bridge_tests.py; do
    python3 -m unittest discover -s tests -p "$test" -v
  done
}
browser() {
  # Minimal Base does not carry browser runtime libraries.
  sudo -n env "PATH=$PATH" DEBIAN_FRONTEND=noninteractive "$(command -v npx)" playwright install-deps chromium
  npx playwright install chromium
}
case "$1" in
  application)
    deps "${native[@]}" "${integration[@]}"
    node_install 24.24.0
    (cd webadmin; npm ci --no-audit --no-fund)
    build "$RUNNER_TEMP/dc24h-build"
    ctest --test-dir "$RUNNER_TEMP/dc24h-build" --output-on-failure --parallel "$(nproc)" --timeout 180
    if [[ "$UBUNTU_RELEASE" == 24.04 ]]; then
      cmake -S . -B "$RUNNER_TEMP/dc24h-no-database" -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON -DDC24H_ENABLE_DATABASE=OFF -DCMAKE_IGNORE_PATH=/usr/include/mariadb
      cmake --build "$RUNNER_TEMP/dc24h-no-database" --parallel "$(nproc)" --target dc24h
      ctest --test-dir "$RUNNER_TEMP/dc24h-no-database" --output-on-failure --parallel "$(nproc)" -R '^database\.disabled$'
    fi
    sudo -n systemctl disable --now certbot.timer
    sudo -n unshare --mount --net --propagation private -- /usr/bin/python3 tests/tls_renewal_acme_tests.py "$RUNNER_TEMP/dc24h-build/dc24h" /usr/bin/pebble
    sudo -n env "GITHUB_ACTIONS=$GITHUB_ACTIONS" "RUNNER_ENVIRONMENT=$RUNNER_ENVIRONMENT" /usr/bin/python3 tests/tls_renewal_systemd_tests.py
    (
      cd webadmin
      for script in build build:remote:ci build:public:ci build:enrollment:ci build:stage4-init; do npm run "$script"; done
      npm test
      npm audit --omit=dev --audit-level=high
      browser
      npm run test:e2e
      npm run test:integration -- "$RUNNER_TEMP/dc24h-build/dc24h"
    )
    python_policy
    ;;
  address|undefined)
    deps "${native[@]}"
    cmake -S . -B "$RUNNER_TEMP/sanitizer" -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTING=ON -DDC24H_SANITIZER="$1"
    cmake --build "$RUNNER_TEMP/sanitizer" --parallel "$(nproc)"
    ctest --test-dir "$RUNNER_TEMP/sanitizer" --output-on-failure --parallel "$(nproc)" --timeout 180
    ;;
  stage3)
    mkdir -p "$RUNNER_TEMP/evidence"
    deps "${native[@]}" openssl ncdc mariadb-server apache2
    node_install 24.24.0
    (cd webadmin; npm ci --no-audit --no-fund)
    # All groups exercise the same offline-built binary. Only sanitized bundles leave WSL.
    image="ubuntu-$UBUNTU_RELEASE"
    output="$RUNNER_TEMP/evidence"
    result=0
    python3 -m stage3.run run offline --sha "$SOURCE_SHA" --image "$image" --build "$RUNNER_TEMP/stage3-build" --output "$output/stage3-offline-$image-$GITHUB_RUN_ATTEMPT" --parallel "$(nproc)" || result=1
    fixture=failure
    if sudo -n systemd-run --wait --collect --quiet --property=User=nobody --property=NoNewPrivileges=yes --property=PrivateNetwork=yes --property=ProtectSystem=strict /bin/true; then fixture=success; fi
    python3 -m stage3.run run sandbox --sha "$SOURCE_SHA" --image "$image" --output "$output/stage3-sandbox-$image-$GITHUB_RUN_ATTEMPT" --sudo-result "$fixture" || result=1
    for group in two-client tls-fixtures stability; do
      python3 -m stage3.run run "$group" --sha "$SOURCE_SHA" --image "$image" --binary "$output/binary" --output "$output/stage3-$group-$image-$GITHUB_RUN_ATTEMPT" || result=1
    done
    rm -rf "$output/binary"
    exit "$result"
    ;;
  stage4)
    mkdir -p "$RUNNER_TEMP/evidence"
    deps "${native[@]}"
    python_policy
    cmake -S . -B "$RUNNER_TEMP/stage4-build" -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
    cmake --build "$RUNNER_TEMP/stage4-build" --target dc24h --parallel "$(nproc)"
    export DC24H_VM_REPORT_DIR="$RUNNER_TEMP/evidence"
    python3 tests/stage4_ubuntu_vm_probe_tests.py "$RUNNER_TEMP/stage4-build/dc24h"
    node_install 24.24.0
    (
      cd webadmin
      npm ci --no-audit --no-fund
      npm run typecheck
      npm run build:public:ci
      npm run build:enrollment:ci
      npm run build:stage4-init
      npm test
      browser
      npx playwright test tests/public-stage4.spec.ts
    )
    ;;
  storage)
    deps build-essential
    node_install 22.24.0
    cd webadmin
    npm ci --no-audit --no-fund
    npm run build
    npm run build:remote:ci
    node --import tsx --test tests/beta09-audit-continuity.test.ts tests/beta09-private-dirfd.test.ts tests/remote-audit.test.ts tests/remote-incident-journal.test.ts tests/remote-observability.test.ts tests/remote-security-monitor.test.ts tests/remote-status-response.test.ts tests/remote-gateway-auth.test.ts
    fault_mount=$(mktemp -d "$RUNNER_TEMP/beta09-stage4.XXXXXXXX")
    cleanup() { sudo umount "$fault_mount" || true; rmdir "$fault_mount" || true; }
    trap cleanup EXIT
    sudo mount -t tmpfs -o size=4m,nosuid,nodev,noexec,mode=0700 tmpfs "$fault_mount"
    sudo chown "$(id -u):$(id -g)" "$fault_mount"
    printf 'dc24h-beta09-disposable\n' > "$fault_mount/.dc24h-beta09-disposable"
    python3 ../scripts/beta09_fail_fsync.py "$RUNNER_TEMP/beta09-fsync-fault.so"
    export DC24H_BETA09_DISPOSABLE_TMPFS="$fault_mount"
    export DC24H_BETA09_FSYNC_SHIM="$RUNNER_TEMP/beta09-fsync-fault.so"
    node --import tsx --test tests/beta09-storage-fault.test.ts
    ;;
  codeql)
    deps "${native[@]}"
    archive="$RUNNER_TEMP/codeql-bundle-linux64.tar.gz"
    curl -fsSL --retry 3 https://github.com/github/codeql-action/releases/download/codeql-bundle-v2.27.4/codeql-bundle-linux64.tar.gz -o "$archive"
    printf '%s  %s\n' 89ed56c8ec6bfccef6a0d2e7fe86da0469ca24b4db08b88016ec134b942c17a4 "$archive" | sha256sum -c -
    tar -xzf "$archive" -C "$RUNNER_TEMP"
    rm "$archive"
    codeql="$RUNNER_TEMP/codeql/codeql"
    "$codeql" version
    # Trace the actual Linux compiler inside WSL, not the Windows host.
    export CODEQL_BUILD_DIR="$RUNNER_TEMP/codeql-build"
    "$codeql" database create "$RUNNER_TEMP/cpp-db" --language=cpp --source-root=. --command='cmake -S . -B "$CODEQL_BUILD_DIR" -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTING=OFF && cmake --build "$CODEQL_BUILD_DIR" --parallel "$(nproc)"'
    "$codeql" database create "$RUNNER_TEMP/js-db" --language=javascript-typescript --source-root=. --build-mode=none
    mkdir -p "$RUNNER_TEMP/sarif"
    "$codeql" database analyze "$RUNNER_TEMP/cpp-db" codeql/cpp-queries:codeql-suites/cpp-code-scanning.qls --format=sarifv2.1.0 --output="$RUNNER_TEMP/sarif/cpp.sarif" --threads=2
    "$codeql" database analyze "$RUNNER_TEMP/js-db" codeql/javascript-queries:codeql-suites/javascript-code-scanning.qls --format=sarifv2.1.0 --output="$RUNNER_TEMP/sarif/javascript.sarif" --threads=2
    python3 scripts/beta07_codeql_sarif_gate.py --input "$RUNNER_TEMP/sarif"
    ;;
  *) echo 'Unknown WSL qualification suite' >&2; exit 2 ;;
esac
