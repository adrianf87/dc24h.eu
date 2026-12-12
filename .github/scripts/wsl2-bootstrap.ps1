# Fresh per-job Ubuntu Base, never reuse or fall back to WSL1.
$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:RUNNER_OS -ne 'Windows') { throw 'Hosted Windows runner required' }
$os = Get-CimInstance Win32_OperatingSystem
$os | Select-Object Caption, Version, BuildNumber, OSArchitecture | Format-List
if ($os.Caption -notmatch 'Windows Server 2025') { throw 'Windows Server 2025 required' }
if ($env:WSL_DISTRO -notmatch '^dc24h-ci-[a-z0-9.-]+$') { throw 'Unexpected distro identifier' }
if ($env:SOURCE_SHA -notmatch '^[a-f0-9]{40}$') { throw 'Exact source SHA required' }
function Linux {
  & wsl.exe -d $env:WSL_DISTRO -u root --exec @args
  if ($LASTEXITCODE -ne 0) { throw "WSL command failed: $LASTEXITCODE" }
}
wsl.exe --version
if ($LASTEXITCODE -ne 0) { throw 'WSL unavailable' }
wsl.exe --status
if ($LASTEXITCODE -ne 0) { throw 'WSL status failed' }
$dir = Join-Path $env:RUNNER_TEMP $env:WSL_DISTRO
New-Item -ItemType Directory -Path $dir | Out-Null
$file = "ubuntu-base-${env:UBUNTU_IMAGE}-base-amd64.tar.gz"
$url = "https://cdimage.ubuntu.com/ubuntu-base/releases/$env:UBUNTU_RELEASE/release"
Invoke-WebRequest "$url/$file" -OutFile (Join-Path $dir $file) -MaximumRetryCount 3
Invoke-WebRequest "$url/SHA256SUMS" -OutFile (Join-Path $dir 'SHA256SUMS') -MaximumRetryCount 3
$entry = Get-Content (Join-Path $dir 'SHA256SUMS') | Select-String -Pattern ('^([a-fA-F0-9]{64})\s+\*?' + [regex]::Escape($file) + '$')
if (@($entry).Count -ne 1) { throw 'Missing or ambiguous Ubuntu checksum' }
$hash = (Get-FileHash (Join-Path $dir $file) -Algorithm SHA256).Hash
if ($hash -ne $entry.Matches[0].Groups[1].Value) { throw 'Ubuntu Base checksum mismatch' }
Write-Host "Ubuntu Base $file SHA256 $hash"
$src = [IO.File]::OpenRead((Join-Path $dir $file))
try {
  $gzip = [IO.Compression.GZipStream]::new($src, [IO.Compression.CompressionMode]::Decompress)
  try {
    $target = [IO.File]::Create((Join-Path $dir 'rootfs.tar'))
    try { $gzip.CopyTo($target) } finally { $target.Dispose() }
  } finally { $gzip.Dispose() }
} finally { $src.Dispose() }
$instance = Join-Path $dir 'instance'
New-Item -ItemType Directory $instance | Out-Null
wsl.exe --import $env:WSL_DISTRO $instance (Join-Path $dir 'rootfs.tar') --version 2
if ($LASTEXITCODE -ne 0) { throw 'WSL2 import failed; nested virtualization may be unavailable' }
$list = (wsl.exe --list --verbose | Out-String) -replace "`0", ''
if ($LASTEXITCODE -ne 0 -or $list -notmatch ('(?m)^\s*\*?\s*' + [regex]::Escape($env:WSL_DISTRO) + '\s+\S+\s+2\s*$')) { throw 'WSL2 registration not confirmed' }
Write-Host $list
# Do not pass multi-line shell code through wsl.exe -c: its argument parser
# can consume the Bash positional separator. Execute literal UTF-8 LF files.
function Invoke-GuestScript {
  param([string]$Name, [string]$Content, [string[]]$Arguments = @())
  $hostScript = Join-Path $dir "$Name.sh"
  [IO.File]::WriteAllText($hostScript, ($Content -replace "`r", '') + "`n", [Text.UTF8Encoding]::new($false))
  $guestScript = (Linux wslpath -a -u $hostScript | Out-String).Trim()
  if (-not $guestScript.StartsWith('/')) { throw 'Guest script path translation failed' }
  Write-Host "Running Linux bootstrap phase: $Name"
  Linux /bin/bash $guestScript @Arguments
}
$script = @'
set -euo pipefail
. /etc/os-release
test "$ID" = ubuntu
test "$VERSION_ID" = "$1"
test "$(uname -m)" = x86_64
uname -r | grep -qi 'microsoft.*wsl2'
cat /etc/os-release
# Start from signed Ubuntu archive, including universe for the project packages.
printf 'deb http://archive.ubuntu.com/ubuntu %s main restricted universe multiverse\n' "$VERSION_CODENAME" "$VERSION_CODENAME-updates" "$VERSION_CODENAME-security" > /etc/apt/sources.list
rm -f /etc/apt/sources.list.d/ubuntu.sources
export DEBIAN_FRONTEND=noninteractive
apt-get -o Acquire::Retries=3 -o APT::Update::Error-Mode=any update
apt-get -o Acquire::Retries=3 install -y --no-install-recommends systemd systemd-sysv dbus procps util-linux sudo ca-certificates git curl xz-utils python3
sed -i 's|http://archive.ubuntu.com|https://archive.ubuntu.com|g' /etc/apt/sources.list
printf '[boot]\nsystemd=true\n[interop]\nenabled=false\nappendWindowsPath=false\n' > /etc/wsl.conf
useradd -m -s /bin/bash ci
printf 'ci ALL=(ALL) NOPASSWD: ALL\n' > /etc/sudoers.d/dc24h-ci
chmod 0440 /etc/sudoers.d/dc24h-ci
visudo -cf /etc/sudoers.d/dc24h-ci
install -d -o ci -g ci /home/ci/tmp
'@
Invoke-GuestScript -Name install-base -Content $script -Arguments @($env:UBUNTU_RELEASE)
wsl.exe --terminate $env:WSL_DISTRO
if ($LASTEXITCODE -ne 0) { throw 'WSL terminate failed' }
Start-Sleep -Seconds 8
$smoke = @'
set -euo pipefail
test "$(cat /proc/1/comm)" = systemd
systemctl --version
systemctl list-units --type=service --no-pager
cat > /etc/systemd/system/dc24h-wsl-smoke.service <<'UNIT'
[Unit]
Description=Disposable WSL2 systemd smoke test
[Service]
Type=oneshot
ExecStart=/usr/bin/touch /run/dc24h-wsl-smoke.ok
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now dc24h-wsl-smoke.service
systemctl is-active --quiet dc24h-wsl-smoke.service
'@
Invoke-GuestScript -Name smoke-systemd -Content $smoke
wsl.exe --terminate $env:WSL_DISTRO
if ($LASTEXITCODE -ne 0) { throw 'WSL restart test failed' }
Start-Sleep -Seconds 8
$restart = @'
set -euo pipefail
test "$(cat /proc/1/comm)" = systemd
for i in $(seq 1 30); do
  if systemctl is-active --quiet dc24h-wsl-smoke.service && test -f /run/dc24h-wsl-smoke.ok; then exit 0; fi
  sleep 2
done
exit 1
'@
Invoke-GuestScript -Name restart-systemd -Content $restart
# Bundle the exact commit, not Windows working-tree files (symlinks, modes, CRLF).
if ((git rev-parse HEAD).Trim() -ne $env:SOURCE_SHA) { throw 'Host checkout SHA mismatch' }
$bundle = Join-Path $dir 'source.bundle'
git bundle create $bundle HEAD
if ($LASTEXITCODE -ne 0) { throw 'Git bundle creation failed' }
$guestBundle = (wsl.exe -d $env:WSL_DISTRO -u root --exec wslpath -a -u $bundle).Trim()
if ($LASTEXITCODE -ne 0) { throw 'Bundle path translation failed' }
$checkout = @'
set -euo pipefail
install -d -o ci -g ci /home/ci/dc24h
runuser -u ci -- git -C /home/ci/dc24h init
runuser -u ci -- git -C /home/ci/dc24h fetch "$1" HEAD
runuser -u ci -- git -C /home/ci/dc24h checkout --detach "$2"
test "$(runuser -u ci -- git -C /home/ci/dc24h rev-parse HEAD)" = "$2"
test "$(stat -f -c %T /home/ci/dc24h)" = ext2/ext3
'@
Invoke-GuestScript -Name checkout-source -Content $checkout -Arguments @($guestBundle, $env:SOURCE_SHA)
