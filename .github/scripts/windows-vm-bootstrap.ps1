# Windows Setup launches this script once as the disposable built-in Administrator.
$ErrorActionPreference = 'Stop'
$root = 'C:\dc24h-tools'
$seed = Split-Path -Parent $PSCommandPath
New-Item -ItemType Directory -Path $root -Force | Out-Null
Start-Transcript -Path "$root\bootstrap.log"
try {
    # Remove the temporary unattended logon as soon as the first logon completes.
    $winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    Set-ItemProperty $winlogon AutoAdminLogon '0'
    Remove-ItemProperty $winlogon DefaultPassword -ErrorAction SilentlyContinue

    $pwsh = Join-Path $env:ProgramFiles 'PowerShell\7'
    Expand-Archive "$seed\powershell.zip" $pwsh
    New-Item -ItemType Junction -Path "$root\pwsh" -Target $pwsh | Out-Null
    Expand-Archive "$seed\git.zip" "$root\git"
    Expand-Archive "$seed\openssh.zip" "$root\ssh"
    $ssh = "$root\ssh\OpenSSH-Win64"
    $toolPath = "$pwsh;$root\git\cmd;" + [Environment]::GetEnvironmentVariable('Path', 'Machine')
    [Environment]::SetEnvironmentVariable('Path', $toolPath, 'Machine')
    $env:Path = $toolPath

    function Restore-Checkout([string]$Destination, [string]$Bundle) {
        & git.exe init --quiet $Destination
        if ($LASTEXITCODE) { throw 'git init failed' }
        & git.exe -C $Destination -c protocol.file.allow=always fetch --quiet $Bundle HEAD
        if ($LASTEXITCODE) { throw 'Cannot fetch the qualification bundle' }
        & git.exe -C $Destination checkout --quiet --detach FETCH_HEAD
        if ($LASTEXITCODE) { throw 'Cannot check out the qualification bundle' }
    }
    Restore-Checkout 'C:\dc24h-src' "$seed\source.bundle"
    Restore-Checkout 'C:\dc24h-src\windows-build95' "$seed\build95.bundle"

    $sshData = Join-Path $env:ProgramData 'ssh'
    New-Item -ItemType Directory -Path $sshData -Force | Out-Null
    Copy-Item "$seed\host-key" "$sshData\ssh_host_ed25519_key"
    Copy-Item "$seed\client.pub" "$sshData\administrators_authorized_keys"
    foreach ($path in "$sshData\ssh_host_ed25519_key", "$sshData\administrators_authorized_keys") {
        & icacls.exe $path /setowner '*S-1-5-32-544'
        if ($LASTEXITCODE) { throw "Cannot set the owner of $path" }
        & icacls.exe $path /inheritance:r /grant:r '*S-1-5-18:(F)' '*S-1-5-32-544:(F)'
        if ($LASTEXITCODE) { throw "Cannot restrict permissions on $path" }
    }
    @'
Port 22
HostKey __PROGRAMDATA__/ssh/ssh_host_ed25519_key
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys
AllowUsers administrator
Subsystem sftp internal-sftp
'@ | Set-Content -LiteralPath "$sshData\sshd_config" -Encoding ascii

    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$ssh\install-sshd.ps1"
    if ($LASTEXITCODE) { throw 'Cannot install the guest SSH service' }
    New-NetFirewallRule -Name 'dc24h-vm-ssh' -DisplayName 'Qualification VM SSH' -Enabled True `
        -Protocol TCP -LocalPort 22 -RemoteAddress 10.0.2.2 -Direction Inbound -Action Allow | Out-Null
    Start-Service sshd
} finally {
    Stop-Transcript
}
