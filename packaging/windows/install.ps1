#requires -Version 7.4
[CmdletBinding()]
param([switch]$VerifyOnly, [string]$Configuration, [switch]$CheckConfiguration, [switch]$UpgradePlan)
$ErrorActionPreference = 'Stop'
$PSNativeCommandArgumentPassing = 'Standard'
Set-StrictMode -Version Latest
$serviceTimeout = [TimeSpan]::FromSeconds(35)

function Assert-PlainPath([string]$Path) {
    if ((Get-Item -LiteralPath $Path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Unexpected reparse point in $Path"
    }
}

function Assert-Inventory([string]$Root, $Inventory, [switch]$CurrentRelease) {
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
    foreach ($name in 'bin/dc24h.exe', 'LICENSE', 'profile.json', 'dc24h.example.json', 'languages/pl/messages.tsv',
        'languages/us/messages.tsv', 'database/migrations/manifest.json', 'webadmin/dist/index.html',
        'webadmin/dist/.dc24h-build.json', 'webadmin/windows-local.mjs') {
        if (!$Inventory.files.Contains($name)) { throw "Required file missing $name" }
    }
    if ($CurrentRelease) {
        foreach ($name in 'bin/dc24h-service-controller.exe', 'bin/dc24h-maxmind.exe', 'dc24h.ini.example',
            'maintenance/backup.ps1', 'maintenance/backup-archive.ps1', 'maintenance/deploy-certificate.ps1',
            'maintenance/install-service-operations.ps1',
            'maintenance/maintenance.psm1') {
            if (!$Inventory.files.Contains($name)) { throw "Required file missing $name" }
        }
        if ($Inventory.files.Contains('bin/dc24h-owner.exe')) {
            foreach ($name in 'bin/dc24h-account-admin.exe', 'bin/dc24h-webadmin-service.exe',
                'bin/dc24h-maintenance.exe', 'bin/dc24h-remote-files.node',
                'webadmin/windows-stage4.mjs', 'webadmin/windows-stage4-database.mjs', 'webadmin/windows-stage4-third-party.txt',
                'webadmin/windows-remote.mjs', 'webadmin/windows-remote-third-party.txt', 'webadmin/dist/.dc24h-vite.json',
                'webadmin/remote-private-init.mjs', 'webadmin/remote-mfa-tool.mjs', 'webadmin/remote-passkey-recovery.mjs',
                'webadmin/remote-audit-archive.mjs', 'webadmin/remote-incident-journal.mjs',
                'database/stage4/0001_tables.sql', 'database/stage4/0011_registration_terms.sql',
                'webadmin/stage4/index.html', 'webadmin/stage4/panel-react.js', 'webadmin/stage4/panel.css',
                'webadmin/stage4/panel.js', 'webadmin/stage4/zasady.html',
                'webadmin/stage4/panel-base.css', 'webadmin/stage4/panel-console.css',
                'webadmin/stage4/panel-operations.css', 'webadmin/stage4/panel-session.js',
                'maintenance/install-stage4.ps1', 'maintenance/stage4-runtime.example.json',
                'maintenance/install-remote.ps1', 'maintenance/stage4-host-maintenance.ps1',
                'maintenance/stage4-certificate-maintenance.ps1',
                'maintenance/public-proxy-tls.psm1', 'maintenance/deploy-public-certificate.ps1',
                'maintenance/bootstrap.psm1', 'maintenance/setup.example.json') {
                if (!$Inventory.files.Contains($name)) { throw "Required Stage IV file missing $name" }
            }
        }
    }
}

$source = Join-Path $PSScriptRoot 'payload'
Assert-PlainPath "$PSScriptRoot/inventory.json"
$inventory = Get-Content -Raw -LiteralPath "$PSScriptRoot/inventory.json" | ConvertFrom-Json -AsHashtable
Assert-Inventory $source $inventory -CurrentRelease
$profile = Get-Content -Raw -LiteralPath "$source/profile.json" | ConvertFrom-Json
if ($profile.version -cne $inventory.version -or $profile.platform -cne 'windows-x64' -or
    $profile.schema -ne 1 -or $profile.hub_migration -ne 15 -or $profile.webadmin_migration -ne 11 -or
    $profile.service -cne 'dc24h' -or $profile.account -cne 'NT SERVICE\dc24h') { throw 'Incompatible Windows profile' }
if ($VerifyOnly) {
    if ($Configuration -or $CheckConfiguration -or $UpgradePlan) { throw 'Use -VerifyOnly on its own' }
    return
}
. (Join-Path $source 'maintenance/install-service-operations.ps1')

if ($CheckConfiguration -and !$Configuration) { throw 'Supply -Configuration when using -CheckConfiguration' }
if ($UpgradePlan -and $Configuration) { throw 'Use -UpgradePlan with an existing installation' }
if (!$IsWindows -or ![Environment]::Is64BitProcess -or
    !( [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator) )) { throw 'Run with elevated Windows x64 PowerShell' }
$os = Get-CimInstance Win32_OperatingSystem
if ($os.ProductType -eq 1 -or $os.BuildNumber -notin $profile.builds) { throw 'Unsupported server version' }
$setup = $null
if ($Configuration) {
    if (!$inventory.files.Contains('maintenance/bootstrap.psm1')) { throw 'Windows setup requires the MariaDB-enabled package' }
    Import-Module -Name "$source/maintenance/bootstrap.psm1" -Scope Local
    $setup = Read-WindowsSetup $Configuration
}
if ($CheckConfiguration) {
    try {
        New-WindowsSetupState $setup $source
        Write-Output 'Windows setup configuration valid'
    } finally {
        if ($setup.Scratch -and (Test-Path -LiteralPath $setup.Scratch)) {
            Remove-Item -LiteralPath $setup.Scratch -Force -Recurse
        }
    }
    return
}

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
    if ($UpgradePlan -and !$upgrade) { throw 'An existing managed installation is required' }
    $stage4Services = @()
    $setupServices = @('dc24h-stage4', 'dc24h-maintenance', 'dc24h-webadmin')
    $setupDirectories = @('dc24h-stage4', 'dc24h-stage4-webadmin', 'dc24h-stage4-shared', 'dc24h-maintenance')
    if ($setup -and ($upgrade -or (Get-Service -Name $setupServices -ErrorAction SilentlyContinue) -or
        ($setupDirectories | Where-Object { Test-Path -LiteralPath (Join-Path $env:ProgramData $_) }))) {
        throw 'Configured Windows setup requires an empty dc24h installation'
    }
    if ($upgrade) {
        if ($service.PathName -ne $command -or $service.StartName -ne $profile.account) { throw 'Unmanaged service' }
        Assert-PlainPath $data
        Assert-PlainPath $program
        if (Test-Path -LiteralPath "$data/.tls-deploy-pending") {
            throw 'Recover the interrupted ADCS deployment before upgrading'
        }
        if (Test-Path -LiteralPath (Join-Path $env:ProgramData 'dc24h-maintenance\.public-tls-pending')) {
            throw 'Recover the interrupted public HTTPS deployment before upgrading'
        }
        Assert-PlainPath "$data/inventory.json"
        $previous = Get-Content -Raw -LiteralPath "$data/inventory.json" | ConvertFrom-Json -AsHashtable
        Assert-Inventory $program $previous
        $installed = Get-Content -Raw -LiteralPath "$program/profile.json" | ConvertFrom-Json
        if ($installed.version -cne $previous.version -or $installed.version -cnotin $profile.from -or
            $installed.schema -ne $profile.schema -or $installed.platform -cne $profile.platform -or
            $installed.hub_migration -ne $profile.hub_migration -or
            $installed.webadmin_migration -ne $profile.webadmin_migration) {
            throw 'Unsupported upgrade or database migration'
        }
        $token = Get-StatusToken
        $stage4Services = @(Get-Stage4Services $inventory)
        if ($UpgradePlan) {
            Write-UpgradePlan $previous $inventory $profile $stage4Services
            return
        }
    } elseif ((Test-Path -LiteralPath $program) -or (Test-Path -LiteralPath $data)) {
        throw 'Refusing to overwrite an unmanaged installation'
    }

    $created = $madeData = $moved = $published = $wasRunning = $false
    $cleanup = $true
    $temporary = $null
    try {
        Copy-Item -LiteralPath $source -Destination $stage -Recurse -Force
        Assert-Inventory $stage $inventory -CurrentRelease
        if ($setup) {
            Assert-HubVersion $stage $profile.version
            New-WindowsSetupState $setup $stage
            Initialize-WindowsSetup $setup $stage
        }
        if ($upgrade) {
            $status = (Get-Service -Name dc24h).Status
            if ($status -notin 'Running', 'Stopped') { throw 'Wait for the dc24h service transition before upgrading' }
            $wasRunning = $status -eq 'Running'
            foreach ($item in $stage4Services) { Stop-CheckedService $item.Name }
            Stop-CheckedService dc24h
            Move-InstallDirectory $program $backup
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
            if ($setup) {
                Publish-WindowsSetup $setup $data
            } else {
                Copy-Item -LiteralPath "$stage/dc24h.example.json" -Destination "$data/dc24h.json"
                [IO.File]::WriteAllText("$data/api.token", [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)))
                # The virtual service account checks the secret file owner.
                icacls.exe "$data/api.token" /setowner '*S-1-5-32-544' | Out-Null
                if ($LASTEXITCODE) { throw 'Cannot set API token owner' }
            }
            $token = Get-StatusToken
        }
        Move-InstallDirectory $stage $program
        $published = $true
        if ($setup) {
            $runtime = $setup.Scratch
            & "$program/maintenance/install-stage4.ps1" -RuntimeJson "$runtime/webadmin-runtime.json" `
                -MaintenanceIni "$runtime/authority.ini" -DatabasePasswordFile "$runtime/authority.password" `
                -EnableHubControl -EnableMaintenance -Confirm:$false
            $setup.CompanionServices = $setupServices
            $setup.Published.Add((Join-Path $data 'gateway.token'))
            $setup.Published.Add((Join-Path $data 'live.token'))
        } else {
            # Delay executing the verified image until its directory is published.
            Assert-HubVersion $program $profile.version
        }
        try { Start-CheckedHub $profile.version $token }
        catch {
            throw [InvalidOperationException]::new("Hub startup check failed. $($_.Exception.Message)", $_.Exception)
        }
        if ($setup) {
            foreach ($name in $setup.CompanionServices) {
                Start-CheckedService $name
                Invoke-ServiceControl config $name start= delayed-auto
            }
        }
        if ($upgrade -and !$wasRunning) { Stop-CheckedService dc24h }
        [array]::Reverse($stage4Services)
        foreach ($item in $stage4Services) {
            if ($item.Running) { Start-CheckedService $item.Name }
        }
        # Publish exactly the inventory used to validate both payload copies.
        $temporary = "$data/inventory-$([guid]::NewGuid()).json"
        $inventory | ConvertTo-Json -Depth 4 | Set-Content -Encoding utf8NoBOM -LiteralPath $temporary
        [IO.File]::Move($temporary, "$data/inventory.json", $true)
        if ($setup) { Write-Output "WebAdmin Owner account ID $($setup.WebOwnerId)" }
    } catch {
        $failure = $_
        try {
            if ($published) {
                if ($setup -and $setup.CompanionServices) {
                    foreach ($name in 'dc24h-webadmin', 'dc24h-maintenance', 'dc24h-stage4') { Stop-CheckedService $name }
                }
                foreach ($name in 'dc24h-remote', 'dc24h-webadmin', 'dc24h-maintenance', 'dc24h-stage4') {
                    foreach ($item in $stage4Services) {
                        if ($item.Name -eq $name) { Stop-CheckedService $name }
                    }
                }
                Stop-CheckedService dc24h
                Move-InstallDirectory $program $stage
                $published = $false
            }
            if ($moved) { Move-InstallDirectory $backup $program }
            if ($wasRunning) { Start-CheckedHub $installed.version $token }
            foreach ($name in 'dc24h-stage4', 'dc24h-maintenance', 'dc24h-webadmin', 'dc24h-remote') {
                foreach ($item in $stage4Services) {
                    if ($item.Running -and $item.Name -eq $name) { Start-CheckedService $item.Name }
                }
            }
            if ($created) { Invoke-ServiceControl delete dc24h }
            if ($setup) {
                foreach ($name in $setup.CompanionServices) { Invoke-ServiceControl delete $name }
                if ($setup.CompanionServices) {
                    foreach ($directory in $setupDirectories) {
                        $path = Join-Path $env:ProgramData $directory
                        if (Test-Path -LiteralPath $path) {
                            Assert-PlainPath $path
                            Remove-Item -LiteralPath $path -Recurse -Force
                        }
                    }
                }
                Undo-WindowsSetup $setup
            }
            if ($madeData) {
                # Only remove files made by the installer during this attempt.
                Remove-Item -LiteralPath "$data/dc24h.json", "$data/api.token" -ErrorAction SilentlyContinue
            }
        } catch {
            $cleanup = $false
            throw "Installation failed ($($failure.Exception.Message)). Rollback also failed ($($_.Exception.Message)). Check the service, staged payload at $stage, and previous payload at $backup."
        }
        throw
    } finally {
        if ($cleanup) {
            if ($temporary -and (Test-Path -LiteralPath $temporary)) {
                Remove-Item -LiteralPath $temporary -Force -ErrorAction Continue
            }
            if ($madeData -and !$published -and !(Get-ChildItem -LiteralPath $data -Force)) { [IO.Directory]::Delete($data) }
            if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction Continue }
        }
        if ($setup -and $setup.Scratch -and (Test-Path -LiteralPath $setup.Scratch)) {
            Remove-Item -LiteralPath $setup.Scratch -Force -Recurse -ErrorAction Continue
        }
    }
    if ($moved) { Remove-Item -LiteralPath $backup -Recurse -Force -ErrorAction Continue }
} finally {
    if ($owned) { $lock.ReleaseMutex() }
    $lock.Dispose()
}
