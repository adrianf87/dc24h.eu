# Windows Setup launches this script once as the disposable built-in Administrator.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$root = 'C:\dc24h-tools'
$seed = Split-Path -Parent $PSCommandPath
New-Item -ItemType Directory -Path $root -Force | Out-Null
Start-Transcript -Path "$root\bootstrap.log"
$serial = [IO.Ports.SerialPort]::new('COM1', 115200)
$serial.WriteTimeout = 1000
try { $serial.Open() } catch { Write-Verbose 'The VM serial console is unavailable' }

function Write-BootProgress([string]$Message) {
    Write-Host $Message
    try {
        if ($serial.IsOpen) { $serial.WriteLine($Message) }
    } catch { Write-Verbose 'Cannot write to the VM serial console' }
}

try {
    Write-BootProgress 'Windows setup finished. Extracting the qualification tools.'
    # Remove the temporary unattended logon as soon as the first logon completes.
    $winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    Set-ItemProperty $winlogon AutoAdminLogon '0'
    Remove-ItemProperty $winlogon DefaultPassword -ErrorAction SilentlyContinue

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $pwsh = Join-Path $env:ProgramFiles 'PowerShell\7'
    [IO.Compression.ZipFile]::ExtractToDirectory("$seed\powershell.zip", $pwsh)
    New-Item -ItemType Junction -Path "$root\pwsh" -Target $pwsh | Out-Null
    [IO.Compression.ZipFile]::ExtractToDirectory("$seed\git.zip", "$root\git")
    [IO.Compression.ZipFile]::ExtractToDirectory("$seed\openssh.zip", "$root\ssh")
    Copy-Item -LiteralPath "$seed\node.msi" -Destination "$root\node.msi"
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
    Write-BootProgress 'Restoring the candidate and Build 95 checkouts.'
    Restore-Checkout 'C:\dc24h-src' "$seed\source.bundle"
    Restore-Checkout 'C:\dc24h-src\windows-build95' "$seed\build95.bundle"

    Write-BootProgress 'Configuring the loopback SSH transport.'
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
    Write-BootProgress 'The OpenSSH service is ready.'
} catch {
    Write-BootProgress "Windows bootstrap failed ($($_.FullyQualifiedErrorId))."
    throw
} finally {
    $serial.Dispose()
    Stop-Transcript
}
