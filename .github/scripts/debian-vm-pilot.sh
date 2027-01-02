#!/usr/bin/env bash
# Disposable Debian KVM guest runner for compatibility and qualification.
set -Eeuo pipefail
umask 077
fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
trap 'rc=$?; printf "Pilot failed at line %s (exit %s)\n" "$LINENO" "$rc" >&2' ERR
mode=${DEBIAN_TEST_MODE:-pilot}
case "$mode" in pilot|release|address|undefined|thread|fuzz|integration|security) ;; *) fail "Invalid test mode" ;; esac
case "$DEBIAN_VERSION:$DEBIAN_SUITE" in
  11:bullseye|12:bookworm|13:trixie) ;;
  *) echo "Unsupported guest" >&2; exit 2 ;;
esac
[[ "$SOURCE_SHA" =~ ^[0-9a-f]{40}$ ]] || fail "Invalid source SHA"
actual_sha=$(git rev-parse HEAD)
test "$actual_sha" = "$SOURCE_SHA" || fail "Checkout SHA mismatch: $actual_sha != $SOURCE_SHA"
test "${GITHUB_ACTIONS:-}" = true || fail "Not running in GitHub Actions"
test "${RUNNER_ENVIRONMENT:-}" = github-hosted || fail "Not a GitHub-hosted runner"
. /etc/os-release
test "$ID" = ubuntu && test "$VERSION_ID" = 24.04 || fail "Expected Ubuntu 24.04 host"
test -c /dev/kvm || fail "KVM device unavailable"
# Package post-install/udev may reset the ACL between workflow steps.
sudo -n setfacl -m "u:$(id -u):rw" /dev/kvm
test -r /dev/kvm && test -w /dev/kvm || fail "Cannot access /dev/kvm"
vcpus=$(nproc)
[[ "$vcpus" =~ ^[1-9][0-9]*$ ]] || fail "Invalid available CPU count"
# Keep 2 GiB available to the Ubuntu host and QEMU overhead.
available_mib=$(awk '/^MemAvailable:/ {print int($2/1024)}' /proc/meminfo)
[[ "$available_mib" =~ ^[0-9]+$ ]] || fail "Cannot determine available host memory"
guest_mib=$((available_mib - 2048))
(( guest_mib >= 4096 )) || fail "Insufficient available RAM for Debian VM"
printf 'Host verified: SHA=%s, vCPUs=%s, guest RAM=%s MiB\n' "$actual_sha" "$vcpus" "$guest_mib"

dir=$(mktemp -d "$RUNNER_TEMP/debian-vm.XXXXXX")
pid=
cleanup() {
  local rc=$?
  if (( rc != 0 )); then
    printf 'Debian VM pilot failed (exit %s); inspect the preceding stage diagnostics.\n' "$rc" >&2
  fi
  if [[ -n "$pid" ]]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  rm -rf -- "$dir"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Use the dated build so all jobs download the same image during upstream rotations.
image_lock=$(jq -ser --arg version "$DEBIAN_VERSION" --arg suite "$DEBIAN_SUITE" '
  select(length == 1) | .[0] | select(.schema == 1) | .images[$version]
  | select(.suite == $suite and (.build | test("^[0-9]{8}-[0-9]+\\z")) and
      (.sha512 | test("^[a-f0-9]{128}\\z")))
  | [.build, .sha512] | @tsv
' .github/debian-cloud-images.json) || fail "Invalid Debian image lock for $DEBIAN_VERSION:$DEBIAN_SUITE"
read -r image_build expected_image_digest <<< "$image_lock"
image=debian-$DEBIAN_VERSION-generic-amd64-$image_build.qcow2
base=https://cloud.debian.org/images/cloud/$DEBIAN_SUITE/$image_build
curl_opts=(--fail --silent --show-error --location --proto '=https' --proto-redir '=https' --retry 2 --connect-timeout 20 --max-time 600)
printf 'Downloading Debian %s checksum and cloud image\n' "$DEBIAN_VERSION"
curl "${curl_opts[@]}" "$base/SHA512SUMS" -o "$dir/SHA512SUMS"
curl "${curl_opts[@]}" "$base/$image" -o "$dir/$image"
(
  cd "$dir"
  awk -v name="$image" '$2 == name || $2 == "*"name {print; n++} END {if(n!=1) exit 1}' SHA512SUMS > image.sha512
  sha512sum --check --strict image.sha512
  sha512sum "$image" > "$dir/image.digest"
  test "$(awk '{print $1}' "$dir/image.digest")" = "$expected_image_digest" || fail "Debian image digest does not match the image lock"
  cat "$dir/image.digest"
)
qemu-img resize -f qcow2 "$dir/$image" 24G
qemu-system-x86_64 --version

# Generate per-job SSH credentials and provision a known guest host key.
# No GitHub token, deployment secret, or host filesystem is shared.
ssh-keygen -q -t ed25519 -N '' -f "$dir/client"
ssh-keygen -q -t ed25519 -N '' -f "$dir/host"
{
  cat <<'CLOUD'
#cloud-config
disable_root: true
ssh_pwauth: false
ssh_quiet_keygen: true
ssh_deletekeys: true
apt:
  preserve_sources_list: true
  # This disposable guest installs signed dependencies explicitly during CI.
  conf: |
    APT::Periodic::Enable "0";
runcmd:
  - [touch, /run/dc24h-cloud-init-complete]
users:
  - name: ci
    shell: /bin/bash
    lock_passwd: true
    sudo: ["ALL=(ALL) NOPASSWD:ALL"]
    ssh_authorized_keys:
CLOUD
  printf '      - %s\n' "$(cat "$dir/client.pub")"
  printf 'ssh_keys:\n  ed25519_private: |\n'
  sed 's/^/    /' "$dir/host"
  printf '  ed25519_public: %s\n' "$(cat "$dir/host.pub")"
  if [[ "$mode" == security ]]; then
    printf 'write_files:\n  - path: /run/dc24h-debian-stage4\n    owner: root:root\n    permissions: "0444"\n    content: "%s"\n' "$SOURCE_SHA"
  fi
} > "$dir/user-data"
printf 'instance-id: dc24h-%s\nlocal-hostname: dc24h-debian-ci\n' "$GITHUB_RUN_ID" > "$dir/meta-data"
cloud-localds "$dir/seed.img" "$dir/user-data" "$dir/meta-data"
printf '[127.0.0.1]:2222 %s\n' "$(cat "$dir/host.pub")" > "$dir/known_hosts"

printf 'Starting Debian guest with %s vCPUs and %s MiB RAM\n' "$vcpus" "$guest_mib"
# Refresh ACL immediately before QEMU startup; never run QEMU as root.
sudo -n setfacl -m "u:$(id -u):rw" /dev/kvm
qemu-system-x86_64 -accel kvm -cpu host -smp "$vcpus" -m "$guest_mib" \
  -drive "file=$dir/$image,format=qcow2,if=virtio" \
  -drive "file=$dir/seed.img,format=raw,if=virtio,readonly=on" \
  -netdev user,id=net0,hostfwd=tcp:127.0.0.1:2222-:22 \
  -device virtio-net-pci,netdev=net0 -display none \
  -serial "file:$dir/serial.log" -monitor none -no-reboot &
pid=$!

ssh_opts=(-i "$dir/client" -o IdentitiesOnly=yes -o BatchMode=yes
  -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$dir/known_hosts"
  -o GlobalKnownHostsFile=/dev/null -o ConnectTimeout=5)
guest=ci@127.0.0.1
ready=0
for attempt in $(seq 1 90); do
  kill -0 "$pid" || fail "QEMU terminated before guest SSH became ready"
  if ssh "${ssh_opts[@]}" -p 2222 "$guest" true >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 5
done
test "$ready" = 1 || fail "Guest SSH did not become ready"
echo "Guest SSH ready; waiting for cloud-init"
# Newer cloud-init (Debian 13) reports warnings as exit 2 even when done.
# Never ignore that exit blindly: only warning/deprecation-only completion
# is acceptable for this pilot, and all required provisioning checks must pass.
rc=0
ssh "${ssh_opts[@]}" -p 2222 "$guest" timeout 180 cloud-init status --wait || rc=$?
case "$rc" in
  0) ;;
  2)
    # Keep raw cloud-init diagnostics private because cloud-config holds an SSH key.
    status_rc=0
    ssh "${ssh_opts[@]}" -p 2222 "$guest" timeout 30 cloud-init status --format json \
      > "$dir/cloud-status.json" 2>/dev/null || status_rc=$?
    test "$status_rc" = 2 || fail "Unexpected cloud-init status on diagnostic query"
    jq -se '
      def no_diagnostic: . == null or . == [] or . == {} or . == "" or . == false or . == 0;
      def warnings_only:
        type == "object" and (.errors | no_diagnostic) and (.error | no_diagnostic) and
        ((if has("recoverable_errors") then .recoverable_errors else {} end) |
          type == "object" and all(to_entries[];
            (.value | type == "array" and all(.[]; type == "string")) and
            ((.value | length) == 0 or .key == "WARNING" or .key == "DEPRECATED")));
      length == 1 and (.[0] | . as $status | .status == "done" and .extended_status == "degraded done" and
        warnings_only and (.recoverable_errors | any(.[]; length > 0)) and
        all(("init-local", "init", "config", "final", "modules-config", "modules-final");
          . as $stage | $status | if has($stage) then .[$stage] | warnings_only else true end))
    ' "$dir/cloud-status.json" >/dev/null 2>&1 || fail "Cloud-init did not finish with classified warnings only"
    # Validate submitted config without printing it or private key material.
    ssh "${ssh_opts[@]}" -p 2222 "$guest" sudo -n cloud-init schema --system >/dev/null 2>&1 ||
      fail "Cloud-init configuration schema validation failed"
    echo "Cloud-init completed with warnings only; validating provisioning"
    ;;
  *) echo "Cloud-init failed or timed out (exit $rc)" >&2; exit "$rc" ;;
esac
ssh "${ssh_opts[@]}" -p 2222 "$guest" bash -s <<'CLOUD_CHECK'
set -Eeuo pipefail
test -f /run/dc24h-cloud-init-complete
test "$(id -un)" = ci
test "$(id -u)" != 0
sudo -n true
test "$(ps -p 1 -o comm=)" = systemd
sudo -n /usr/sbin/sshd -T | grep -Fx 'passwordauthentication no'
if [[ "$(apt-config shell periodic APT::Periodic::Enable)" != "periodic='0'" ]]; then
  echo "Disposable Debian guest still has periodic APT transactions enabled" >&2
  exit 1
fi
echo "Cloud-init provisioning checks passed"
CLOUD_CHECK

# Bundle only committed source/history; no credentials or local worktree files.
git bundle create "$dir/source.bundle" HEAD
scp "${ssh_opts[@]}" -P 2222 "$dir/source.bundle" "$guest:source.bundle"
if [[ "$mode" == release || "$mode" == integration || "$mode" == security ]]; then
  node_home=$(dirname "$(dirname "$(readlink -f "$(command -v node)")")")
  case "$node_home" in "$RUNNER_TOOL_CACHE"/node/*/x64) ;; *) fail "Unexpected Node toolcache location" ;; esac
  test "$(node -p 'process.versions.node.split(".")[0]')" = 24
  tar -czf "$dir/node24.tar.gz" -C "$node_home" .
  scp "${ssh_opts[@]}" -P 2222 "$dir/node24.tar.gz" "$guest:node24.tar.gz"
fi
ssh "${ssh_opts[@]}" -p 2222 "$guest" bash -s -- "$SOURCE_SHA" "$DEBIAN_VERSION" "$DEBIAN_SUITE" "$vcpus" "$mode" <<'GUEST'
set -Eeuo pipefail
expected_sha=$1
expected_version=$2
expected_suite=$3
expected_vcpus=$4
mode=$5
trap 'rc=$?; printf "Guest failed at line %s (exit %s)\n" "$LINENO" "$rc" >&2' ERR
. /etc/os-release
test "$ID" = debian
test "$VERSION_ID" = "$expected_version"
test "$VERSION_CODENAME" = "$expected_suite"
test "$(uname -m)" = x86_64
test "$(ps -p 1 -o comm=)" = systemd
test "$(systemd-detect-virt)" = kvm
test "$(id -u)" != 0
sudo -n true
cat /etc/os-release
uname -a
systemctl --version
jobs=$(nproc)
[[ "$jobs" =~ ^[1-9][0-9]*$ ]]
test "$jobs" = "$expected_vcpus" || { echo "Guest CPU allocation mismatch: $jobs != $expected_vcpus" >&2; exit 1; }
printf 'Guest available build threads: %s\n' "$jobs"

# Do not impersonate a GitHub-hosted Ubuntu runner. Installation is scoped
# to this disposable Debian guest, not the production VPS.
if [[ "$expected_version" == 11 ]]; then
  # Bullseye's final signed security index and packages are now archived.
  # Expiration is disabled for this frozen suite only; signatures still apply.
  sudo -n sed -i -E \
    's@^(deb(-src)?) http://security\.debian\.org/debian-security bullseye-security main$@\1 [check-valid-until=no signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] https://archive.debian.org/debian-security bullseye-security main@' \
    /etc/apt/sources.list
  grep -Eq '^deb \[.*\] https://archive.debian.org/debian-security bullseye-security main$' /etc/apt/sources.list
fi
sudo -n apt-get -o Acquire::Retries=2 -o APT::Update::Error-Mode=any update
sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends git ca-certificates
git init -q source
cd source
git fetch "$HOME/source.bundle" HEAD
git checkout --detach FETCH_HEAD
test "$(git rev-parse HEAD)" = "$expected_sha"
native_deps=(cmake libssl-dev nlohmann-json3-dev)
compiler=c++
if [[ "$expected_version" == 11 ]]; then
  sudo -n bash scripts/install-bullseye-toolchain.sh
  export PATH="/opt/dc24h-bullseye/bin:$PATH"
  export CMAKE_TOOLCHAIN_FILE=/opt/dc24h-bullseye/share/dc24h/cmake/bullseye.cmake
  native_deps=()
  compiler=clang++-19
fi
if [[ "$mode" == security ]]; then
  exec bash .github/scripts/debian-vm-stage4.sh "$expected_sha" "$expected_version" "$expected_vcpus"
fi
if [[ "$mode" == integration ]]; then
  exec bash .github/scripts/debian-vm-stage3.sh "$expected_sha" "$expected_version" "$expected_vcpus"
fi
if [[ "$mode" != pilot ]]; then
  exec bash .github/scripts/debian-vm-stage2.sh "$mode" "$expected_sha" "$expected_version" "$expected_vcpus"
fi
bash .github/scripts/install-ci-deps.sh \
  build-essential jq libutf8proc-dev libgcrypt20-dev libcurl4-openssl-dev libmaxminddb-dev \
  libarchive-dev zlib1g-dev libmariadb-dev libexpat1-dev libzip-dev pkg-config "${native_deps[@]}"
"$compiler" --version
cmake --version
openssl version
build="$HOME/dc24h-build"
cmake -S . -B "$build" -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF
cmake --build "$build" --parallel "$(nproc)" --target dc24h-install-support
programs_json=$(jq -cn --arg source "$PWD" '[$source]' | "$build/dc24h-install-support" release-services)
programs=$(jq -er '.programs | if length > 0 then .[] else error("Missing release programs") end' <<< "$programs_json")
mapfile -t targets <<< "$programs"
cmake --build "$build" --parallel "$(nproc)" --target "${targets[@]}" dc24h-stage4-init
"$build/dc24h" --version
"$build/dc24h-install" --help >/dev/null
manifest=$(jq -cn --arg source "$PWD" '[$source]' | "$build/dc24h-install-support" read-upgrade-manifest)
jq -e '.files == "stage4-install-inventory" and (.from | length > 0)' <<< "$manifest" >/dev/null
for target in "${targets[@]}" dc24h-stage4-init; do
  linked=$(ldd "$build/$target")
  [[ "$linked" != *"not found"* ]]
  if [[ "$expected_version" == 11 ]]; then
    dynamic=$(LC_ALL=C readelf -d "$build/$target")
    [[ "$dynamic" == *'Library runpath: [/opt/dc24h-bullseye/lib]'* ]]
  fi
done
linked_hub=$(ldd "$build/dc24h")
[[ "$linked_hub" == *libcrypto.so.3* && "$linked_hub" == *libssl.so.3* ]]
readelf --version-info "$build/dc24h" | grep -Eo 'GLIBC_[0-9.]+' | sort -Vu
echo "Pilot native build succeeded for Debian $expected_version at $expected_sha"
jq -n --arg sha "$expected_sha" --arg os "$ID" --arg version "$VERSION_ID" \
  --arg kernel "$(uname -r)" --arg arch "$(uname -m)" --argjson jobs "$jobs" \
  --arg cmake "$(cmake --version | sed -n '1p')" --arg compiler "$("$compiler" --version | sed -n '1p')" \
  --arg glibc "$(getconf GNU_LIBC_VERSION)" --arg openssl "$(openssl version)" '
    {schema: 1, scope: "stage1-infrastructure", mode: "pilot", source_sha: $sha, guest_os: $os,
      guest_version: $version, guest_kernel: $kernel, architecture: $arch, virtualization: "kvm",
      guest_vcpus: $jobs, native_build: true, systemd_pid1: true,
      tools: {cmake: $cmake, compiler: $compiler, glibc: $glibc, openssl: $openssl}}
  ' > "$HOME/stage1-summary.json"
GUEST

(
  stage=stage2
  if [[ "$mode" == pilot ]]; then stage=stage1; fi
  if [[ "$mode" == integration ]]; then stage=stage3; fi
  if [[ "$mode" == security ]]; then stage=stage4; fi
  output="$RUNNER_TEMP/debian-$stage-evidence"
  mkdir -p "$output"
  scp "${ssh_opts[@]}" -P 2222 "$guest:$stage-summary.json" "$dir/summary.json"
  jq -se --arg sha "$SOURCE_SHA" --arg version "$DEBIAN_VERSION" --arg mode "$mode" \
    --argjson vcpus "$vcpus" --arg run "$GITHUB_RUN_ID" --arg attempt "$GITHUB_RUN_ATTEMPT" \
    --arg digest "$expected_image_digest" '
      select(length == 1) | .[0]
      | select(.source_sha == $sha and .guest_os == "debian" and .guest_version == $version and
          .mode == $mode and .guest_vcpus == $vcpus and .virtualization == "kvm")
      | . + {host_os: "ubuntu-24.04", host_runner: "github-hosted", run_id: $run,
          run_attempt: $attempt, cloud_image_sha512: $digest}
    ' "$dir/summary.json" > "$dir/host-summary.json" || fail "Guest summary identity mismatch"
  mv -- "$dir/host-summary.json" "$output/summary.json"
)
