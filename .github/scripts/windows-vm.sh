#!/usr/bin/env bash
# Boot a disposable Windows Server 2019 guest and run native qualification.
set -Eeuo pipefail
umask 077

failure_reason=
kill_grace=5
fail() {
  failure_reason=$*
  printf 'Windows VM: %s\n' "$failure_reason" >&2
  exit 1
}

monotonic_now() {
  local uptime
  read -r uptime _ < /proc/uptime
  printf '%s\n' "${uptime%%.*}"
}
phase_deadline() {
  local duration=$1 limit=$2 now deadline
  now=$(monotonic_now)
  deadline=$((now + duration))
  printf '%s\n' "$(( deadline < limit ? deadline : limit ))"
}
bounded_command() {
  local deadline=$1 ceiling=$2 now remaining
  shift 2
  now=$(monotonic_now)
  # Count timeout's TERM-to-KILL grace against the deadline.
  remaining=$((deadline - now - kill_grace))
  (( remaining > 0 )) || return 124
  if (( ceiling > 0 && ceiling < remaining )); then remaining=$ceiling; fi
  timeout --signal=TERM --kill-after="${kill_grace}s" "${remaining}s" "$@"
}
pause_before() {
  local deadline=$1 delay=$2 now remaining
  now=$(monotonic_now)
  remaining=$((deadline - now))
  if (( remaining > 0 )); then sleep "$(( remaining < delay ? remaining : delay ))"; fi
}

[[ $# == 2 ]] || fail 'Usage: windows-vm.sh BUILD95_CHECKOUT EVIDENCE_DIRECTORY'
[[ ${SOURCE_SHA:-} =~ ^[0-9a-f]{40}$ ]] || fail 'Invalid source SHA'
run_id=${GITHUB_RUN_ID:-1}
run_attempt=${GITHUB_RUN_ATTEMPT:-1}
[[ $run_id =~ ^[1-9][0-9]*$ && $run_attempt =~ ^[1-9][0-9]*$ ]] || fail 'Invalid run or attempt'
root=$(git rev-parse --show-toplevel)
build95_sha=d3321c731d1e1ae204a3b117bd0c3b41ac806b15
[[ $(git -C "$root" rev-parse HEAD) == "$SOURCE_SHA" ]] || fail 'Unexpected source checkout'
[[ $(git -C "$1" rev-parse HEAD) == "$build95_sha" ]] || fail 'Unexpected Build 95 checkout'
[[ $(git -C "$root" rev-parse --is-shallow-repository) == false && $(git -C "$1" rev-parse --is-shallow-repository) == false ]] ||
  fail 'The qualification bundles require both checkouts to have fetch-depth: 0'
# shellcheck source=/dev/null
. /etc/os-release
[[ $ID == ubuntu && $VERSION_ID == 24.04 && $(uname -m) == x86_64 ]] || fail 'Expected an x86-64 Ubuntu 24.04 host'
[[ -c /dev/kvm && -r /dev/kvm && -w /dev/kvm ]] || fail 'KVM device is unavailable'

mkdir -p -- "$2"
evidence=$(realpath "$2")
work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/dc24h-windows.XXXXXX")
pid=
phase='prepare the guest'
started=$(monotonic_now)
boot_retries=0
ssh_reconnects=0
last_status=
transfer=
stop_guest() {
  if [[ -n $pid ]]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    pid=
  fi
}
cleanup() {
  local status=$?
  if (( status != 0 )); then
    if [[ -S $work/monitor ]]; then
      printf 'info status\n' | timeout 3 socat - "UNIX-CONNECT:$work/monitor" > "$work/qemu-status.log" 2>&1 || true
    fi
    {
      printf 'Windows VM failed while attempting to %s (exit %s).\n' "$phase" "$status"
      printf 'Script elapsed: %s seconds. Boot retries: %s. SSH reconnects: %s.\n' \
        "$(( $(monotonic_now) - started ))" "$boot_retries" "$ssh_reconnects"
      if [[ -n $last_status ]]; then printf 'Last guest status: %s\n' "$last_status"; fi
      if [[ -n $transfer ]]; then printf 'Evidence transfer: %s\n' "$transfer"; fi
      if [[ -n $failure_reason ]]; then
        printf 'Reason: %s\n' "$failure_reason"
      fi
      for log in "$evidence/vm.log" "$work/bootstrap.log" "$work/ssh-ready.log" \
        "$work/qualification-ssh.log" "$work/qemu-status.log"; do
        if [[ -s $log ]]; then
          printf '\n%s\n' "${log##*/}"
          tail -n 12 -- "$log" || true
        fi
      done
    } > "$evidence/failure.log" || true
    cat -- "$evidence/failure.log" >&2 || true
  fi
  stop_guest
  rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'printf "Windows VM command failed at line %s.\n" "$LINENO" >&2' ERR

deadline=${WINDOWS_VM_DEADLINE:-$((started + 165 * 60))}
[[ $deadline =~ ^[1-9][0-9]{0,9}$ ]] || fail 'Invalid Windows VM deadline'
# Preserve time for evidence retrieval from a guest that passes near the cutoff.
# The final 30 seconds are for QEMU diagnostics and cleanup.
work_deadline=$((deadline - 30))
guest_deadline=$((work_deadline - 10 * 60))
(( started + kill_grace < guest_deadline )) || fail 'Shared Windows VM deadline leaves no time for guest preparation'

manifest="$root/.github/windows-vm-downloads.json"
curl_opts=(--fail --silent --show-error --location --proto '=https' --proto-redir '=https'
  --retry 2 --connect-timeout 20 --max-time 1200)
read_digest() {
  jq -er --arg asset "$1" '.windows_server_2019[$asset].sha256 | select(test("^[a-f0-9]{64}\\z"))' "$manifest"
}
verify() {
  local status
  if printf '%s  %s\n' "$2" "$1" | bounded_command "$guest_deadline" 0 sha256sum --check --strict --status; then
    return
  else
    status=$?
  fi
  if (( status == 124 || status == 137 )); then fail "Deadline reached while verifying $(basename "$1")"; fi
  fail "Digest mismatch for $(basename "$1")"
}
download() {
  local asset=$1 dest=$2 url status
  url=$(jq -er --arg asset "$asset" '.windows_server_2019[$asset].url | select(startswith("https://"))' "$manifest")
  if bounded_command "$guest_deadline" 0 curl "${curl_opts[@]}" --output "$dest" "$url"; then
    verify "$dest" "$(read_digest "$asset")"
  else
    status=$?
    if (( $(monotonic_now) + kill_grace >= guest_deadline )); then
      fail "Shared Windows VM deadline reached while downloading the $asset asset"
    fi
    fail "Could not download the $asset asset (exit $status)"
  fi
}

seed="$work/seed"
mkdir -- "$seed"
iso_digest=$(read_digest iso)
iso=${WINDOWS_2019_ISO:-$work/server2019.iso}
printf 'Verifying Microsoft Windows Server 2019 evaluation media\n'
if [[ -n ${WINDOWS_2019_ISO:-} ]]; then
  iso=$(realpath "$iso")
  verify "$iso" "$iso_digest"
else
  download iso "$iso"
fi
for asset in openssh powershell git; do
  download "$asset" "$seed/$asset.zip"
done
phase='download the verified Node.js installer'
download node "$seed/node.msi"
phase='prepare the guest'

bounded_command "$guest_deadline" 0 git -C "$root" bundle create --quiet "$seed/source.bundle" HEAD
bounded_command "$guest_deadline" 0 git -C "$1" bundle create --quiet "$seed/build95.bundle" HEAD
bounded_command "$guest_deadline" 0 ssh-keygen -q -t ed25519 -N '' -f "$work/client"
bounded_command "$guest_deadline" 0 ssh-keygen -q -t ed25519 -N '' -f "$work/host"
cp -- "$work/client.pub" "$seed/client.pub"
cp -- "$work/host" "$seed/host-key"
cp -- "$root/.github/scripts/windows-vm-bootstrap.ps1" "$seed/bootstrap.ps1"
password="Ci9!$(openssl rand -hex 24)"
sed "s/@ADMIN_PASSWORD@/$password/g" "$root/.github/scripts/windows-vm-autounattend.xml" > "$seed/Autounattend.xml"
unset password
bounded_command "$guest_deadline" 0 genisoimage -quiet -J -R -iso-level 3 -V DC24H_CI -o "$work/seed.iso" "$seed"
rm -rf -- "$seed"

phase='boot Windows and open SSH'
vcpus=$(nproc)
if (( vcpus > 8 )); then vcpus=8; fi
# Leave memory for the Ubuntu host, including writeback from the sparse guest disk.
guest_mib=$(awk '/^MemAvailable:/ {print int($2/1024)-3072}' /proc/meminfo)
(( guest_mib >= 6144 )) || fail 'Insufficient host memory for the Windows guest'
if (( guest_mib > 12288 )); then guest_mib=12288; fi
port=22219
boot_timeout_minutes=55
boot_deadline=$(phase_deadline "$((boot_timeout_minutes * 60))" "$guest_deadline")
boot_failure="Windows Setup and guest SSH did not become ready in $boot_timeout_minutes minutes"
if (( boot_deadline == guest_deadline )); then
  boot_failure='Shared Windows VM deadline reached while waiting for guest SSH'
fi
start_guest() {
  local cpu=$1
  bounded_command "$boot_deadline" 0 qemu-img create -f qcow2 "$work/guest.qcow2" 80G
  : > "$work/bootstrap.log"
  printf 'Starting Windows Server 2019 with KVM, %s vCPUs, %s MiB memory, CPU %s\n' "$vcpus" "$guest_mib" "$cpu"
  qemu-system-x86_64 -accel kvm -machine pc \
    -cpu "$cpu" -smp "$vcpus,sockets=1,cores=$vcpus,threads=1" -m "$guest_mib" \
    -drive "file=$work/guest.qcow2,if=ide,index=0,format=qcow2,cache=none,aio=native,discard=unmap" \
    -drive "file=$iso,if=ide,index=2,media=cdrom,format=raw,readonly=on" \
    -drive "file=$work/seed.iso,if=ide,index=3,media=cdrom,format=raw,readonly=on" \
    -boot order=c,once=d -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:$port-:22" \
    -device e1000e,netdev=net0 -display none -serial "file:$work/bootstrap.log" \
    -monitor "unix:$work/monitor,server=on,wait=off" >> "$evidence/vm.log" 2>&1 &
  pid=$!
}
start_guest host

printf '[127.0.0.1]:%s %s\n' "$port" "$(cat "$work/host.pub")" > "$work/known_hosts"
ssh_opts=(-i "$work/client" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=5
  -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$work/known_hosts" -o GlobalKnownHostsFile=/dev/null
  -o ServerAliveInterval=30 -o ServerAliveCountMax=6)
remote=Administrator@127.0.0.1
ready=0
# A nested guest can stall at the Windows logo before Setup reaches first logon.
# Give an active installation its full budget. Retry a stalled boot only once,
# on a clean disk with the alternate CPU profile, within the same deadline.
last_write=$(stat -c %y "$work/guest.qcow2")
last_progress=$(monotonic_now)
while (( $(monotonic_now) + kill_grace < boot_deadline )); do
  kill -0 "$pid" 2>/dev/null || fail 'QEMU terminated before the guest was ready'
  if bounded_command "$boot_deadline" 20 ssh -p "$port" "${ssh_opts[@]}" "$remote" \
      'cmd.exe /c exit 0' >"$work/ssh-ready.log" 2>&1; then
    ready=1
    break
  fi
  if grep -Fq 'Windows bootstrap failed (' "$work/bootstrap.log"; then
    boot_failure='Windows bootstrap stopped before SSH was ready'
    break
  fi
  if (( ! boot_retries )) && [[ ! -s $work/bootstrap.log ]]; then
    disk_write=$(stat -c %y "$work/guest.qcow2")
    now=$(monotonic_now)
    if [[ $disk_write != "$last_write" ]]; then
      last_write=$disk_write
      last_progress=$now
    elif (( now - last_progress >= 12 * 60 && now + kill_grace < boot_deadline )); then
      printf 'No disk writes or bootstrap output for 12 minutes. Retrying Windows Setup with the alternate CPU profile.\n'
      stop_guest
      (( $(monotonic_now) + kill_grace < boot_deadline )) || break
      rm -f -- "$work/guest.qcow2" "$work/monitor"
      boot_retries=1
      start_guest host,hv-relaxed,hv-vapic,hv-spinlocks=0x1fff,hv-time,hv-vpindex,hv-synic,hv-stimer
    fi
  fi
  pause_before "$((boot_deadline - kill_grace))" 5
done
if (( ! ready )); then
  printf 'screendump %s/boot-screen.ppm\n' "$evidence" |
    timeout 5 socat - "UNIX-CONNECT:$work/monitor" >/dev/null 2>&1 || true
  fail "$boot_failure"
fi
cat -- "$work/bootstrap.log"
printf 'Windows Setup complete; running qualification inside the guest\n'
phase='supervise qualification in the guest'
# The guest starts one scheduled task for this source and attempt. Every SSH
# command reconciles that same task and reports only its phase and outcome.
command="\$ErrorActionPreference = 'Stop'; & 'C:\dc24h-src\.github\scripts\windows-vm-task.ps1' -SourceSha '$SOURCE_SHA' -RunId '$run_id' -RunAttempt '$run_attempt'"
encoded=$(printf '%s' "$command" | iconv -f UTF-8 -t UTF-16LE | base64 -w 0)
qualification_deadline=$(phase_deadline "$((120 * 60))" "$guest_deadline")
reconnect_deadline=
completed=0
guest_phase='(dispatch|visual-studio|portable-msvc-(configure|build|test)|webadmin-(node|dependencies|build|contracts|browser-setup|browser-test)|ucrt64-(toolchain|configure|build|test|no-db)|packages|native|evidence)'
while (( $(monotonic_now) + kill_grace < qualification_deadline )); do
  kill -0 "$pid" 2>/dev/null || fail 'QEMU terminated during qualification'
  probe_deadline=$qualification_deadline
  if [[ -n $reconnect_deadline ]] && (( reconnect_deadline < probe_deadline )); then
    probe_deadline=$reconnect_deadline
  fi
  if status=$(bounded_command "$probe_deadline" 20 ssh -p "$port" "${ssh_opts[@]}" "$remote" \
      "C:\\dc24h-tools\\pwsh\\pwsh.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $encoded" \
      2> "$work/qualification-ssh.log"); then
    if [[ -n $reconnect_deadline ]]; then
      printf 'Guest SSH recovered; continuing supervision of the same qualification task.\n'
      reconnect_deadline=
    fi
    status=${status//$'\r'/}
    if [[ $status =~ ^running\ $guest_phase$ ]]; then
      phase="supervise guest qualification (${BASH_REMATCH[1]})"
      if [[ $status != "$last_status" ]]; then printf 'Windows qualification: %s\n' "${BASH_REMATCH[1]}"; fi
      last_status=$status
    elif [[ $status =~ ^done\ (-?[0-9]+)\ $guest_phase$ ]]; then
      last_status=$status
      phase="run guest qualification (${BASH_REMATCH[2]})"
      [[ ${BASH_REMATCH[1]} == 0 ]] || fail "Guest qualification exited with status ${BASH_REMATCH[1]}"
      completed=1
      break
    elif [[ $status =~ ^stopped\ $guest_phase$ ]]; then
      last_status=$status
      phase="run guest qualification (${BASH_REMATCH[1]})"
      fail 'The guest task stopped without recording its outcome'
    else
      fail 'Invalid guest qualification status'
    fi
  else
    status_code=$?
    if (( status_code != 124 && status_code != 137 && status_code != 255 )); then
      fail "Guest qualification status command failed (exit $status_code)"
    fi
    (( $(monotonic_now) + kill_grace < qualification_deadline )) || break
    if [[ -z $reconnect_deadline ]]; then
      printf 'Guest SSH interrupted; reconnecting without restarting qualification.\n'
      reconnect_deadline=$(( $(monotonic_now) + 10 * 60 ))
      ((ssh_reconnects += 1))
    elif (( $(monotonic_now) + kill_grace >= reconnect_deadline )); then
      fail 'Guest SSH did not recover within 10 minutes'
    fi
  fi
  pause_before "$((probe_deadline - kill_grace))" 10
done
if (( ! completed )); then
  if (( qualification_deadline == guest_deadline )); then
    fail 'Shared Windows VM deadline reached during qualification'
  fi
  fail 'Guest qualification did not finish within 120 minutes'
fi
phase='collect qualification evidence'
for file in guest.json msvc.xml native.xml dc24h-windows-x64.zip; do
  for attempt in 1 2 3; do
    transfer="$file (attempt $attempt)"
    (( $(monotonic_now) + kill_grace < work_deadline )) || fail 'Shared Windows VM deadline reached while collecting evidence'
    if bounded_command "$work_deadline" 120 scp -q -P "$port" "${ssh_opts[@]}" \
        "$remote:/C:/dc24h-evidence/$file" "$work/$file" 2> "$work/qualification-ssh.log"; then
      mv -- "$work/$file" "$evidence/$file"
      break
    fi
    (( $(monotonic_now) + kill_grace < work_deadline )) || fail 'Shared Windows VM deadline reached while collecting evidence'
    (( attempt < 3 )) || fail "Could not collect qualification evidence $file after 3 attempts"
    printf 'Retrying transfer of qualification evidence %s.\n' "$file"
    pause_before "$((work_deadline - kill_grace))" 5
  done
done
jq -n --arg source_sha "$SOURCE_SHA" --arg host_image "ubuntu-$VERSION_ID" --arg iso_sha256 "$iso_digest" \
  --arg run_id "$run_id" --arg run_attempt "$run_attempt" \
  '{schema: 1, $source_sha, $host_image, accelerator: "kvm", $iso_sha256, $run_id, $run_attempt}' > "$evidence/host.json"
