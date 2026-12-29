#requires -Version 7.4
[CmdletBinding()]
param([switch]$VerifyOnly)
$ErrorActionPreference = 'Stop'
$PSNativeCommandArgumentPassing = 'Standard'
Set-StrictMode -Version Latest

function Assert-PlainPath([string]$Path) {
    if ((Get-Item -LiteralPath $Path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Unexpected reparse point in $Path"
    }
}

function Assert-Inventory([string]$Root, $Inventory) {
    Assert-PlainPath $Root
    $seen = 0
    foreach ($item in Get-ChildItem -LiteralPath $Root -Recurse -Force) {
        Assert-PlainPath $item.FullName
        if ($item.PSIsContainer) { continue }
        $name = [IO.Path]::GetRelativePath($Root, $item.FullName).Replace('\', '/')
        if (!$Inventory.files.Contains($name) -or
            $Inventory.files[$name] -cne (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash) {
            throw "Unexpected or modified payload file $name"
        }
        ++$seen
    }
    if ($Inventory.schema -ne 1 -or $seen -ne $Inventory.files.Count) { throw 'Incomplete installation inventory' }
    foreach ($name in 'bin/dc24h.exe', 'profile.json', 'dc24h.example.json', 'languages/pl/messages.tsv',
        'languages/us/messages.tsv', 'database/migrations/manifest.json', 'webadmin/dist/index.html',
        'webadmin/dist/.dc24h-build.json', 'webadmin/windows-local.mjs') {
        if (!$Inventory.files.Contains($name)) { throw "Required file missing $name" }
    }
}

function Invoke-ServiceControl {
    & "$env:SystemRoot/System32/sc.exe" @args
    if ($LASTEXITCODE) { throw 'Cannot configure the dc24h service' }
}

function Start-CheckedHub {
    Start-Service -Name dc24h
    (Get-Service -Name dc24h).WaitForStatus('Running', [TimeSpan]::FromSeconds(35))
    $state = & "$program/bin/dc24h.exe" --status "$data/api.token"
    if ($LASTEXITCODE -or ($state | ConvertFrom-Json).server.version -cne $profile.version) {
        throw 'Hub did not report the expected version'
    }
}

$source = Join-Path $PSScriptRoot 'payload'
$inventory = Get-Content -Raw -LiteralPath "$PSScriptRoot/inventory.json" | ConvertFrom-Json -AsHashtable
Assert-Inventory $source $inventory
$profile = Get-Content -Raw -LiteralPath "$source/profile.json" | ConvertFrom-Json
if ($profile.version -cne $inventory.version -or $profile.platform -cne 'windows-x64' -or
    $profile.schema -ne 1 -or $profile.hub_migration -ne 14 -or $profile.webadmin_migration -ne 11 -or
    $profile.service -cne 'dc24h' -or $profile.account -cne 'NT SERVICE\dc24h') { throw 'Incompatible Windows profile' }
if ($VerifyOnly) { return }
if (!$IsWindows -or ![Environment]::Is64BitProcess -or
    !( [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator) )) { throw 'Run with elevated Windows x64 PowerShell' }
$os = Get-CimInstance Win32_OperatingSystem
if ($os.ProductType -eq 1 -or $os.BuildNumber -notin $profile.builds) { throw 'Unsupported server version' }

# Serialize the complete service and directory transaction, including checks
# of the previous installation. Distinct staging names alone cannot prevent
# another installer from changing the live service between those checks.
$lock = [Threading.Mutex]::new($false, 'Global\dc24h-install-v1')
$owned = $false
try {
    try { $owned = $lock.WaitOne(0) } catch [Threading.AbandonedMutexException] {
        $owned = $true
        throw 'Previous installer ended unexpectedly; inspect the installation before retrying'
    }
    if (!$owned) { throw 'Another dc24h installer is running' }

$program = Join-Path $env:ProgramFiles 'dc24h'
$data = Join-Path $env:ProgramData 'dc24h'
$stage = "$program.stage-$([guid]::NewGuid())"
$backup = "$program.previous-$([guid]::NewGuid())"
$command = '"{0}\bin\dc24h.exe" --service --config "{1}\dc24h.json"' -f $program, $data
$service = Get-CimInstance Win32_Service -Filter "Name='dc24h'"
$upgrade = $null -ne $service
if ($upgrade) {
    if ($service.PathName -ne $command -or $service.StartName -ne $profile.account) { throw 'Unmanaged service' }
    Assert-PlainPath $data
    Assert-PlainPath $program
    $installed = Get-Content -Raw -LiteralPath "$program/profile.json" | ConvertFrom-Json
    if ($installed.version -notin $profile.from -or $installed.hub_migration -ne $profile.hub_migration -or
        $installed.webadmin_migration -ne $profile.webadmin_migration -or $installed.platform -ne $profile.platform) {
        throw 'Unsupported upgrade or database migration'
    }
    $previous = Get-Content -Raw -LiteralPath "$data/inventory.json" | ConvertFrom-Json -AsHashtable
    if ($previous.version -cne $installed.version) { throw 'Installed version mismatch' }
    Assert-Inventory $program $previous
} elseif ((Test-Path -LiteralPath $program) -or (Test-Path -LiteralPath $data)) {
    throw 'Refusing to overwrite an unmanaged installation'
}

$created = $madeData = $moved = $published = $stopped = $false
$temporary = $null
try {
    Copy-Item -LiteralPath $source -Destination $stage -Recurse -Force
    Assert-Inventory $stage $inventory
    $version = & "$stage/bin/dc24h.exe" --version
    if ($LASTEXITCODE -or $version -cne "dc24h.eu $($profile.version)") { throw 'Unexpected hub version' }
    if ($upgrade) {
        $stopped = $true
        Stop-Service -Name dc24h
        [IO.Directory]::Move($program, $backup)
        $moved = $true
    } else {
        Invoke-ServiceControl create dc24h binPath= $command start= auto obj= $profile.account
        $created = $true
        Invoke-ServiceControl sidtype dc24h unrestricted
        New-Item -ItemType Directory -Path $data | Out-Null
        $madeData = $true
        Assert-PlainPath $data
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($id in 'S-1-5-18', 'S-1-5-32-544') {
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                [Security.Principal.SecurityIdentifier]::new($id), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
        }
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $profile.account, 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
        Set-Acl -LiteralPath $data -AclObject $acl
        Copy-Item -LiteralPath "$stage/dc24h.example.json" -Destination "$data/dc24h.json"
        [IO.File]::WriteAllText("$data/api.token", [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)))
        # A virtual service account must be able to verify the owner even when
        # the administrator's personal SID is the default creator/owner.
        icacls.exe "$data/api.token" /setowner '*S-1-5-32-544' | Out-Null
        if ($LASTEXITCODE) { throw 'Cannot set API token owner' }
    }
    [IO.Directory]::Move($stage, $program)
    $published = $true
    Start-CheckedHub
    # A compatible upgrade never edits SQL, account keys, tokens, ACLs or operator configuration.
    $temporary = "$data/inventory-$([guid]::NewGuid()).json"
    Copy-Item -LiteralPath "$PSScriptRoot/inventory.json" -Destination $temporary
    [IO.File]::Move($temporary, "$data/inventory.json", $true)
} catch {
    if ($created -or $stopped) { Stop-Service -Name dc24h -ErrorAction SilentlyContinue }
    if ($published) { [IO.Directory]::Move($program, $stage) }
    if ($moved) { [IO.Directory]::Move($backup, $program) }
    if ($stopped -and $service.State -eq 'Running') { Start-Service -Name dc24h }
    if ($created) { Invoke-ServiceControl delete dc24h }
    if ($madeData) {
        # Only the installer-created files from this failed first run.
        Remove-Item -LiteralPath "$data/dc24h.json", "$data/api.token" -ErrorAction SilentlyContinue
        if (!(Get-ChildItem -LiteralPath $data -Force)) { [IO.Directory]::Delete($data) }
    }
    throw
} finally {
    if ($temporary -and (Test-Path -LiteralPath $temporary)) { Remove-Item -LiteralPath $temporary -Force }
    if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
}
if ($moved) { Remove-Item -LiteralPath $backup -Recurse -Force }
} finally {
    if ($owned) { $lock.ReleaseMutex() }
    $lock.Dispose()
}
