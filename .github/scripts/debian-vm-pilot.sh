#!/usr/bin/env bash
# Disposable Debian KVM guest runner for compatibility and qualification.
set -Eeuo pipefail
umask 077
fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
trap 'rc=$?; printf "Pilot failed at line %s (exit %s)\n" "$LINENO" "$rc" >&2' ERR
mode=${DEBIAN_TEST_MODE:-pilot}
case "$mode" in pilot|release|address|undefined|thread|fuzz|integration|security) ;; *) fail "Invalid test mode" ;; esac
case "$DEBIAN_VERSION:$DEBIAN_SUITE" in
  12:bookworm|13:trixie) ;;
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
image_lock=$(python3 - "$DEBIAN_VERSION" "$DEBIAN_SUITE" <<'PY'
import json
import re
import sys
with open(".github/debian-cloud-images.json") as stream:
    lock = json.load(stream)
image = lock["images"][sys.argv[1]]
if (lock["schema"] != 1 or image["suite"] != sys.argv[2]
        or not re.fullmatch(r"[0-9]{8}-[0-9]+", image["build"])
        or not re.fullmatch(r"[a-f0-9]{128}", image["sha512"])):
    sys.exit("Invalid Debian image lock")
print(image["build"], image["sha512"])
PY
)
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
ssh "${ssh_opts[@]}" -p 2222 "$guest" bash -s <<'CLOUD_WAIT'
set -Eeuo pipefail
rc=0
timeout 180 cloud-init status --wait || rc=$?
case "$rc" in
  0) ;;
  2)
    python3 - <<'PY'
import json
import subprocess
import sys

result = subprocess.run(
    ["cloud-init", "status", "--format", "json"],
    capture_output=True, text=True, timeout=30,
)
if result.returncode != 2:
    sys.exit("Unexpected cloud-init status on diagnostic query")
try:
    status = json.loads(result.stdout)
except (ValueError, TypeError):
    sys.exit("Could not parse cloud-init status")
if status.get("status") != "done" or status.get("extended_status") != "degraded done":
    sys.exit("Cloud-init did not finish in a warning-only degraded state")
stages = ("init-local", "init", "config", "final", "modules-config", "modules-final")
counts = {}
for name, record in [("aggregate", status)] + [(s, status[s]) for s in stages if s in status]:
    if not isinstance(record, dict) or record.get("errors") or record.get("error"):
        sys.exit(f"Cloud-init reports a provisioning error in {name}")
    errors = record.get("recoverable_errors", {})
    if not isinstance(errors, dict):
        sys.exit(f"Invalid cloud-init recoverable error data in {name}")
    for level, messages in errors.items():
        if not isinstance(messages, list) or not all(isinstance(m, str) for m in messages):
            sys.exit(f"Invalid cloud-init diagnostic in {name}")
        # Do not log raw messages: cloud-config contains a disposable SSH host key.
        print(f"cloud-init {name}: {level} count={len(messages)}")
        if messages and level not in {"WARNING", "DEPRECATED"}:
            sys.exit(f"Cloud-init reports a non-warning error in {name}")
        if name == "aggregate":
            counts[level] = len(messages)
if not any(counts.values()):
    sys.exit("Cloud-init exit 2 had no classified warning")
print("Cloud-init completed with warnings only; validating provisioning")
PY
    # Validate submitted config without printing it or private key material.
    sudo -n cloud-init schema --system >/dev/null 2>&1 || {
      echo "Cloud-init configuration schema validation failed" >&2
      exit 1
    }
    ;;
  *) echo "Cloud-init failed or timed out (exit $rc)" >&2; exit "$rc" ;;
esac
test -f /run/dc24h-cloud-init-complete
test "$(id -un)" = ci
test "$(id -u)" != 0
sudo -n true
test "$(ps -p 1 -o comm=)" = systemd
sudo -n /usr/sbin/sshd -T | grep -Fx 'passwordauthentication no'
echo "Cloud-init provisioning checks passed"
CLOUD_WAIT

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
ssh "${ssh_opts[@]}" -p 2222 "$guest" bash -s -- "$SOURCE_SHA" "$DEBIAN_VERSION" "$vcpus" "$mode" <<'GUEST'
set -Eeuo pipefail
expected_sha=$1
expected_version=$2
expected_vcpus=$3
mode=$4
trap 'rc=$?; printf "Guest failed at line %s (exit %s)\n" "$LINENO" "$rc" >&2' ERR
. /etc/os-release
test "$ID" = debian && test "$VERSION_ID" = "$expected_version"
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
sudo -n apt-get -o Acquire::Retries=2 -o APT::Update::Error-Mode=any update
sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends git ca-certificates
git init -q source
cd source
git fetch "$HOME/source.bundle" HEAD
git checkout --detach FETCH_HEAD
test "$(git rev-parse HEAD)" = "$expected_sha"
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
  build-essential cmake python3 libutf8proc-dev libgcrypt20-dev libssl-dev \
  libcurl4-openssl-dev libmaxminddb-dev libarchive-dev zlib1g-dev libmariadb-dev nlohmann-json3-dev \
  libexpat1-dev libzip-dev pkg-config
c++ --version
cmake --version
openssl version
cmake -S . -B "$HOME/dc24h-build" -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF
cmake --build "$HOME/dc24h-build" --parallel "$(nproc)" --target dc24h
test -x "$HOME/dc24h-build/dc24h"
echo "Pilot native build succeeded for Debian $expected_version at $expected_sha"
python3 - "$expected_sha" "$expected_version" "$jobs" <<'PY'
import json
import pathlib
import platform
import sys
sha, version, jobs = sys.argv[1:]
summary = {"schema": 1, "scope": "stage1-infrastructure", "mode": "pilot",
           "source_sha": sha, "guest_os": "debian", "guest_version": version,
           "guest_kernel": platform.release(), "architecture": platform.machine(),
           "virtualization": "kvm", "guest_vcpus": int(jobs),
           "native_build": True, "systemd_pid1": True}
(pathlib.Path.home() / "stage1-summary.json").write_text(json.dumps(summary, indent=2) + "\n")
PY
GUEST

(
  stage=stage2
  if [[ "$mode" == pilot ]]; then stage=stage1; fi
  if [[ "$mode" == integration ]]; then stage=stage3; fi
  if [[ "$mode" == security ]]; then stage=stage4; fi
  output="$RUNNER_TEMP/debian-$stage-evidence"
  mkdir -p "$output"
  scp "${ssh_opts[@]}" -P 2222 "$guest:$stage-summary.json" "$dir/summary.json"
  python3 - "$dir" "$output" "$SOURCE_SHA" "$DEBIAN_VERSION" "$mode" "$vcpus" <<'PY'
import json
import os
import pathlib
import sys

directory, output, sha, version, mode, vcpus = sys.argv[1:]
directory = pathlib.Path(directory)
summary = json.loads((directory / "summary.json").read_text())
expected = {"source_sha": sha, "guest_os": "debian", "guest_version": version,
            "mode": mode, "guest_vcpus": int(vcpus), "virtualization": "kvm"}
if any(summary.get(k) != v for k, v in expected.items()):
    sys.exit("Guest summary identity mismatch")
summary.update({"host_os": "ubuntu-24.04", "host_runner": "github-hosted",
                "run_id": os.environ["GITHUB_RUN_ID"], "run_attempt": os.environ["GITHUB_RUN_ATTEMPT"],
                "cloud_image_sha512": (directory / "image.digest").read_text().split()[0]})
(pathlib.Path(output) / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
PY
)
