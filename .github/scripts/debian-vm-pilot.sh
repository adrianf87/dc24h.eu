#!/usr/bin/env bash
# Experimental compatibility pilot, not release qualification.
set -Eeuo pipefail
umask 077
case "$DEBIAN_VERSION:$DEBIAN_SUITE" in
  12:bookworm|13:trixie) ;;
  *) echo "Unsupported guest" >&2; exit 2 ;;
esac
[[ "$SOURCE_SHA" =~ ^[0-9a-f]{40}$ ]]
test "$(git rev-parse HEAD)" = "$SOURCE_SHA"
test "$GITHUB_ACTIONS" = true
test "$RUNNER_ENVIRONMENT" = github-hosted
test -c /dev/kvm && test -w /dev/kvm

dir=$(mktemp -d "$RUNNER_TEMP/debian-vm.XXXXXX")
pid=
cleanup() {
  if [[ -n "$pid" ]]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  rm -rf -- "$dir"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Debian's current official cloud images use HTTPS-delivered SHA512SUMS.
# This is a rolling image for the pilot; pin a reviewed image and digest
# before converting this job into a mandatory release qualification.
image=debian-$DEBIAN_VERSION-generic-amd64.qcow2
base=https://cloud.debian.org/images/cloud/$DEBIAN_SUITE/latest
curl_opts=(--fail --silent --show-error --location --proto '=https' --proto-redir '=https' --retry 2 --connect-timeout 20 --max-time 600)
curl "${curl_opts[@]}" "$base/SHA512SUMS" -o "$dir/SHA512SUMS"
curl "${curl_opts[@]}" "$base/$image" -o "$dir/$image"
(
  cd "$dir"
  awk -v name="$image" '$2 == name || $2 == "*"name {print; n++} END {if(n!=1) exit 1}' SHA512SUMS > image.sha512
  sha512sum --check --strict image.sha512
  sha512sum "$image"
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
ssh_genkeytypes: []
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
} > "$dir/user-data"
printf 'instance-id: dc24h-%s\nlocal-hostname: dc24h-debian-ci\n' "$GITHUB_RUN_ID" > "$dir/meta-data"
cloud-localds "$dir/seed.img" "$dir/user-data" "$dir/meta-data"
printf '[127.0.0.1]:2222 %s\n' "$(cat "$dir/host.pub")" > "$dir/known_hosts"

qemu-system-x86_64 -accel kvm -cpu host -smp 2 -m 4096 \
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
  kill -0 "$pid"
  if ssh "${ssh_opts[@]}" -p 2222 "$guest" true >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 5
done
test "$ready" = 1 || { echo "Guest SSH did not become ready" >&2; exit 1; }
ssh "${ssh_opts[@]}" -p 2222 "$guest" 'timeout 180 cloud-init status --wait'

# Bundle only committed source/history; no credentials or local worktree files.
git bundle create "$dir/source.bundle" HEAD
scp "${ssh_opts[@]}" -P 2222 "$dir/source.bundle" "$guest:source.bundle"
ssh "${ssh_opts[@]}" -p 2222 "$guest" bash -s -- "$SOURCE_SHA" "$DEBIAN_VERSION" <<'GUEST'
set -Eeuo pipefail
expected_sha=$1
expected_version=$2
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

# Do not impersonate a GitHub-hosted Ubuntu runner. Installation is scoped
# to this disposable Debian guest, not the production VPS.
sudo -n apt-get -o Acquire::Retries=2 -o APT::Update::Error-Mode=any update
sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends git ca-certificates
git init -q source
cd source
git fetch "$HOME/source.bundle" HEAD
git checkout --detach FETCH_HEAD
test "$(git rev-parse HEAD)" = "$expected_sha"
bash .github/scripts/install-ci-deps.sh \
  build-essential cmake python3 libutf8proc-dev libgcrypt20-dev libssl-dev \
  libcurl4-openssl-dev libmaxminddb-dev libmariadb-dev nlohmann-json3-dev \
  libexpat1-dev libzip-dev python3-dev pkg-config
c++ --version
cmake --version
openssl version
cmake -S . -B "$HOME/dc24h-build" -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF
cmake --build "$HOME/dc24h-build" --parallel 2 --target dc24h
test -x "$HOME/dc24h-build/dc24h"
echo "Pilot native build succeeded for Debian $expected_version at $expected_sha"
GUEST
