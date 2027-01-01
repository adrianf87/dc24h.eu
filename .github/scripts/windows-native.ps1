#requires -Version 7.4
# Use a disposable Windows Server guest. StagedPackages accepts local packages for an offline run.
[CmdletBinding()]
param([string]$StagedPackages, [string]$MariaDbArchive, [switch]$QualifyRemoteWebAdmin, [switch]$QualifyStage4Maintenance,
      [switch]$QualifyLocalWebAdmin)
$ErrorActionPreference = 'Stop'
if ((!$StagedPackages -and $env:RUNNER_ENVIRONMENT -ne 'github-hosted') -or !$env:RUNNER_TEMP -or !$IsWindows) {
    throw 'Windows integration requires an empty, disposable server'
}

function Test-QualificationFixtureStage([IO.FileSystemInfo]$Stage) {
    return $Stage -is [IO.DirectoryInfo] -and !($Stage.Attributes -band [IO.FileAttributes]::ReparsePoint) -and
        $Stage.Name -cmatch '\Adc24h\.stage-[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\z'
}

function Initialize-Build95GuestFixture([string]$Package, [string]$Program, [string]$State, [string]$Version) {
    $PSNativeCommandArgumentPassing = 'Standard'
    & "$Package/install.ps1" -VerifyOnly
    $lock = [Threading.Mutex]::new($false, 'Global\dc24h-install-v1')
    $owned = $false
    try {
        try { $owned = $lock.WaitOne(0) } catch [Threading.AbandonedMutexException] {
            $owned = $true
            throw
        }
        if (!$owned -or (Get-Service dc24h -ErrorAction SilentlyContinue) -or
            (Test-Path -LiteralPath $Program) -or (Test-Path -LiteralPath $State)) {
            throw 'The verified Build 95 fixture requires an empty, exclusive installation'
        }
        Copy-Item -LiteralPath "$Package/payload" -Destination $Program -Recurse
        Import-Module -Name "$Package/payload/maintenance/maintenance.psm1" -Scope Local
        Assert-LocalPath $Program
        $command = '"{0}\bin\dc24h.exe" --service --config "{1}\dc24h.json"' -f $Program, $State
        $sc = Join-Path $env:SystemRoot 'System32/sc.exe'
        & $sc create dc24h binPath= $command start= auto obj= 'NT SERVICE\dc24h'
        if ($LASTEXITCODE) { throw 'Cannot create the Build 95 fixture service' }
        & $sc sidtype dc24h unrestricted
        if ($LASTEXITCODE) { throw 'Cannot configure the Build 95 fixture service SID' }
        $reader = Get-RoleSid dc24h
        if (!$reader) { throw 'Build 95 fixture service SID was not available' }
        New-PrivateDirectory $State @($reader)
        Copy-Item -LiteralPath "$Program/dc24h.example.json" -Destination "$State/dc24h.json"
        New-RoleToken "$State/api.token" @($reader)
        Copy-Item -LiteralPath "$Package/inventory.json" -Destination "$State/inventory.json"
        Start-Service dc24h
        $status = & "$Program/bin/dc24h.exe" --status "$State/api.token"
        if ($LASTEXITCODE -or ($status | ConvertFrom-Json).server.version -cne $Version) {
            throw 'The verified Build 95 fixture did not start its original hub'
        }
        Write-Host 'Windows Server 2019 upgrade starts from a verified Build 95 payload and native service.'
    } finally {
        if ($owned) { $lock.ReleaseMutex() }
        $lock.Dispose()
    }
}

$runtime = Join-Path $env:MSYS_ROOT 'ucrt64/bin'
$root = Join-Path $env:RUNNER_TEMP 'dc24h test'
$full = Join-Path $env:RUNNER_TEMP 'dc24h-windows-x64'
$minimal = Join-Path $env:RUNNER_TEMP 'dc24h-no-db'
$previous = Join-Path $env:RUNNER_TEMP 'dc24h-build95'
$state = Join-Path $env:ProgramData 'dc24h'
$program = Join-Path $env:ProgramFiles 'dc24h'
if ((Get-Service dc24h,dc24h-stage4,dc24h-webadmin,dc24h-maintenance,dc24h-remote -ErrorAction SilentlyContinue) -or
    (Test-Path $state) -or (Test-Path $program)) {
    throw 'Expected an empty server'
}
$eventSource = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\dc24h-remote'
if ($QualifyRemoteWebAdmin -and ((Test-Path -LiteralPath $eventSource) -or
    (Get-NetFirewallRule -PolicyStore PersistentStore -Name 'dc24h-remote-loopback-egress-v1' -ErrorAction SilentlyContinue))) {
    throw 'Expected no prior Remote WebAdmin firewall rule or event source on a disposable server'
}
New-Item -ItemType Directory -Path $root | Out-Null
if ($StagedPackages) {
    $full = Join-Path $StagedPackages 'db-on'
    $minimal = Join-Path $StagedPackages 'db-off'
    $previous = Join-Path $StagedPackages 'build95'
} else {
    $packager = (Resolve-Path -LiteralPath './packaging/windows/package.ps1').Path
    $build = (Resolve-Path -LiteralPath 'build-win').Path
    # Exercise relative output paths after moving to the operator's destination.
    Push-Location -LiteralPath $env:RUNNER_TEMP
    try {
        & $packager -Build $build -Destination ((Split-Path -Leaf $full) + '/') -Runtime $runtime
    } finally {
        Pop-Location
    }
    if (!(Test-Path -LiteralPath "$full.zip" -PathType Leaf)) { throw 'Windows package ZIP did not reach the relative destination' }
    & ./packaging/windows/package.ps1 -Build build-no-db -Destination $minimal -Runtime $runtime
    & ./windows-build95/packaging/windows/package.ps1 -Build build-win95 -Destination $previous -Runtime $runtime
}
& "$full/install.ps1" -VerifyOnly
& "$minimal/install.ps1" -VerifyOnly
& "$previous/install.ps1" -VerifyOnly
$installLock = [Threading.Mutex]::new($false, 'Global\dc24h-install-v1')
if (!$installLock.WaitOne(0)) { throw 'Unexpected installer lock on empty runner' }
try {
    # A separate process must not touch the live installation while another
    # installer owns the mutex (mutex acquisition is reentrant on one thread).
    $errors = "$root/installer-lock-errors.txt"
    $blocked = Start-Process pwsh -ArgumentList '-NoProfile', '-NonInteractive', '-File', "`"$full/install.ps1`"" `
        -RedirectStandardError $errors -Wait -PassThru
    if (!$blocked.ExitCode -or (Get-Content -Raw -LiteralPath $errors) -notmatch 'Another dc24h installer is running' -or
        (Get-Service dc24h -ErrorAction SilentlyContinue) -or (Test-Path $state) -or (Test-Path $program)) {
        throw 'Concurrent installer was not safely refused'
    }
} finally {
    $installLock.ReleaseMutex()
    $installLock.Dispose()
}
$hub = "$full/payload/bin/dc24h.exe"
$noDbHub = "$minimal/payload/bin/dc24h.exe"
$oldHub = "$previous/payload/bin/dc24h.exe"
$oldVersion = '0.9.20-rc.2+build.95'
$previousProfile = Get-Content -Raw -LiteralPath "$previous/payload/profile.json" | ConvertFrom-Json
if ($previousProfile.version -cne $oldVersion) { throw 'Upgrade fixture requires the published Build 95 package' }
$candidateProfile = Get-Content -Raw -LiteralPath "$full/payload/profile.json" | ConvertFrom-Json
$newVersion = $candidateProfile.version
if ($newVersion -eq $oldVersion -or $oldVersion -cnotin $candidateProfile.from -or
    $previousProfile.hub_migration -ne $candidateProfile.hub_migration -or
    $previousProfile.webadmin_migration -ne $candidateProfile.webadmin_migration) {
    throw 'Upgrade fixture requires compatible migration levels and a supported previous release'
}
Copy-Item -LiteralPath "$full/payload/dc24h.ini.example" -Destination "$root/example.ini"
& $hub --config "$root/example.ini" --check-config
if ($LASTEXITCODE) { throw 'Packaged Windows INI example refused' }

# Create secrets outside the checkout. The broad and linked cases contain
# copies of an otherwise valid token so only the file checks can refuse them.
$userSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
function Protect-Secret([string]$File) {
    $acl = Get-Acl -LiteralPath $File
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($rule in $acl.Access) { $acl.RemoveAccessRuleSpecific($rule) }
    foreach ($sid in $userSid, 'S-1-5-18', 'S-1-5-32-544') {
        $identity = [Security.Principal.SecurityIdentifier]::new($sid)
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($identity, 'FullControl', 'Allow'))
    }
    Set-Acl -LiteralPath $File -AclObject $acl
}
function New-TestSecret([string]$File) {
    [IO.File]::WriteAllText($File, '')
    Protect-Secret $File
    [IO.File]::WriteAllText($File, [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)))
}
New-Item -ItemType Directory -Path "$root/transport-logs" | Out-Null
Protect-Secret "$root/transport-logs"
New-TestSecret "$root/api.token"
New-TestSecret "$root/wrong.token"
New-TestSecret "$root/db.password"
Copy-Item "$root/api.token" "$root/broad.token"
icacls.exe "$root/broad.token" /grant '*S-1-1-0:(R)' | Out-Null
if ($LASTEXITCODE) { throw 'Cannot set broad fixture ACL' }
Copy-Item "$root/api.token" "$root/copy.token"
Protect-Secret "$root/copy.token"
New-Item -ItemType HardLink -Path "$root/linked.token" -Target "$root/copy.token" | Out-Null
New-Item -ItemType SymbolicLink -Path "$root/redirect.token" -Target "$root/api.token" | Out-Null
@'
[req]
prompt=no
distinguished_name=subject
x509_extensions=leaf
[subject]
CN=localhost
[leaf]
basicConstraints=critical,CA:FALSE
subjectAltName=DNS:localhost
extendedKeyUsage=serverAuth
'@ | Set-Content -LiteralPath "$root/leaf.cnf" -Encoding ascii
& "$runtime/openssl.exe" req -x509 -newkey rsa:2048 -nodes -days 1 -config "$root/leaf.cnf" -out "$root/server.pem" -keyout "$root/server.key"
if ($LASTEXITCODE) { throw 'Cannot create the temporary ADCS leaf' }
Protect-Secret "$root/server.key"
& "$runtime/openssl.exe" req -x509 -newkey rsa:2048 -nodes -days 1 -config "$root/leaf.cnf" -out "$root/renewed.pem" -keyout "$root/renewed.key"
if ($LASTEXITCODE) { throw 'Cannot create the replacement ADCS leaf' }
Protect-Secret "$root/renewed.key"
@'
[hublist]
enabled = on
register_on_startup = off
targets = https://registry.example.invalid/register

[hublist.identity]
address = adcs://hub.example.invalid:1512
'@ | Set-Content -LiteralPath "$root/hublist.ini" -Encoding utf8NoBOM
$checked = & $noDbHub --config "$root/hublist.ini" --check-config
if ($LASTEXITCODE -or $checked -ne 'Configuration OK') { throw 'Windows rejected the Hublist registration settings' }
# Pass every shared console override to both packaged hubs, including repeated IPv4/IPv6 listeners.
$overrides = @(
    '--config', "$root/hublist.ini", '--listen', '127.0.0.1:1511', '--listen', '[::1]:1511',
    '--adcs-listen', '127.0.0.1:1512', '--adcs-listen', '[::1]:1512',
    '--tls-cert', "$root/server.pem", '--tls-key', "$root/server.key",
    '--max-connections', '512', '--max-sessions', '384', '--max-users', '256', '--idle-timeout', '300',
    '--log-file', "$root/transport-logs/overrides.log", '--log-level', 'warning',
    '--log-chat', 'off', '--log-connections', 'on', '--language', 'pl',
    '--max-per-ip', '16', '--accepts-per-minute', '120', '--frames-per-second', '30',
    '--max-invalid-frames', '3', '--tls-handshake-timeout', '17', '--partial-frame-timeout', '7',
    '--discard-timeout', '8'
)
foreach ($binary in $hub, $noDbHub) {
    $checked = & $binary @overrides --check-config
    if ($LASTEXITCODE -or $checked -cne 'Configuration OK') { throw 'Windows rejected the console overrides' }
    $configuration = & $binary @overrides --show-configuration
    if ($LASTEXITCODE) { throw 'Windows rejected the configuration summary' }
    $configuration = $configuration | ConvertFrom-Json
    if ($configuration.mode -cne 'hub' -or $configuration.database.enabled -or
        $configuration.authentication.tls_handshake_timeout_seconds -ne 17) {
        throw 'Unexpected Windows configuration summary'
    }
    # Both files are valid on their own. Never combine one profile's credentials with another's listeners.
    foreach ($arguments in @(
        @('--config', "$root/example.ini", '--config', "$root/hublist.ini", '--check-config'),
        @('--check-config', '--config'),
        @('--config', '--check-config'),
        @('--config', '', '--check-config')
    )) {
        $message = & $binary @arguments 2>&1
        if ($LASTEXITCODE -ne 1 -or "$message" -cne 'Provide --config only once with a file') {
            throw 'Windows did not reject an ambiguous configuration argument'
        }
    }
}
$settings = @{
    adc_port = 16117; adcs_port = 16118; certificate = 'server.pem'; private_key = 'server.key'
    api_token_file = 'api.token'; tls_timeout_seconds = 1
}
$probe = $settings.Clone()
$probe.gateway_token_file = 'brama-Łódź.token'
$profilePath = Join-Path $root 'Łódź próba.json'
$probe | ConvertTo-Json | Set-Content -LiteralPath $profilePath -Encoding utf8NoBOM
$checked = & $noDbHub --config $profilePath --tls-key "$root/server.key" --check-config
if ($LASTEXITCODE -or $checked -cne 'Configuration OK') { throw 'Windows rejected valid Unicode paths' }
$message = & $noDbHub --config $profilePath --tls-key "$root/BRAMA-ŁÓDŹ.TOKEN" --show-configuration 2>&1
if ($LASTEXITCODE -ne 1 -or "$message" -cne 'Windows service tokens require distinct paths') {
    throw 'TLS override reused a Windows gateway token'
}
$probe.gateway_token_file = "gateway`0.token"
$probe | ConvertTo-Json | Set-Content -LiteralPath $profilePath -Encoding utf8NoBOM
$message = & $noDbHub --config $profilePath --show-configuration 2>&1
if ($LASTEXITCODE -ne 1 -or "$message" -cne 'Configuration path contains invalid UTF-8 or formatting characters') {
    throw 'Windows accepted a truncated JSON path'
}
$settings | ConvertTo-Json | Set-Content "$root/config.json" -Encoding utf8NoBOM
npm --prefix webadmin run test:integration -- $noDbHub $root
if ($LASTEXITCODE) { throw 'Database-free Windows hub failed' }
$settings.address = '::1'
$settings | ConvertTo-Json | Set-Content "$root/config.json" -Encoding utf8NoBOM
npm --prefix webadmin run test:integration -- $noDbHub $root
if ($LASTEXITCODE) { throw 'IPv6 Windows hub failed' }
$settings.address = '127.0.0.1'

$version = '11.4.14'
$archive = $MariaDbArchive
if (!$archive) {
    $archive = "$root/mariadb.zip"
    Invoke-WebRequest -Uri "https://archive.mariadb.org/mariadb-$version/winx64-packages/mariadb-$version-winx64.zip" -OutFile $archive
}
if ((Get-FileHash $archive).Hash -ne '9d9b410eb7b65f6616f29d933d76ee90cf7af4ba179a2d437e0f09f5bf6650df') {
    throw 'Unexpected MariaDB archive'
}
Expand-Archive $archive -DestinationPath $root
$bin = "$root/mariadb-$version-winx64/bin"
& "$PSScriptRoot/windows-setup-check.ps1" -Package $full -Fixture $root -MariaDbBin $bin
$password = Get-Content -Raw "$root/db.password"
& "$bin/mariadb-install-db.exe" "--datadir=$root/data" "--password=$password" --port=16119 --silent
if ($LASTEXITCODE) { throw 'MariaDB bootstrap failed' }
$db = Start-Process "$bin/mariadbd.exe" -ArgumentList '--no-defaults', "--datadir=`"$root/data`"", '--bind-address=127.0.0.1', '--port=16119' -PassThru
try {
    . (Join-Path $PSScriptRoot 'windows-native-installation.ps1')

    . (Join-Path $PSScriptRoot 'windows-native-stage4.ps1')

    if ($QualifyLocalWebAdmin -or $QualifyRemoteWebAdmin) {
        $roleMetadata = $provisioned | Select-Object -Last 1
        if ($roleMetadata -notmatch '^owner_id=([1-9]\d*) owner_revision=1$') { throw 'Missing active Windows fixture Owner' }
        $fixtureActor = $Matches[1]
    }
    if ($QualifyLocalWebAdmin) {
        $priorDisposable = $env:DC24H_DISPOSABLE_WINDOWS_FIXTURE
        try {
            $env:DC24H_DISPOSABLE_WINDOWS_FIXTURE = '1'
            & ./webadmin/tests/windows-local-qualification.ps1 -WebAdminSource ((Resolve-Path webadmin).Path) `
                -FixtureDirectory "$root/local-qualification" -OpenSsl "$runtime/openssl.exe" -ActorId $fixtureActor `
                -AccountPasswordFile "$root/owner.password" -MaintenanceIni "$root/maintenance.ini" `
                -HubTokenFile "$state/status.token"
        } finally { $env:DC24H_DISPOSABLE_WINDOWS_FIXTURE = $priorDisposable }
    }
    if ($QualifyStage4Maintenance) {
        & "$PSScriptRoot/windows-maintenance-native.ps1" -Root $root -MariaDbBin $bin -RuntimeBin $runtime
    }
    if ($QualifyRemoteWebAdmin) {
        $priorDisposable = $env:DC24H_DISPOSABLE_WINDOWS_FIXTURE
        try {
            $env:DC24H_DISPOSABLE_WINDOWS_FIXTURE = '1'
            & ./webadmin/tests/windows-remote-qualification.ps1 -WebAdminSource ((Resolve-Path webadmin).Path) `
                -FixtureDirectory "$root/remote-qualification" -OpenSsl "$runtime/openssl.exe" -ActorId $fixtureActor `
                -AccountPasswordFile "$root/owner.password" -Stage4AdministratorPasswordFile "$root/db.password" `
                -Stage4AuthorityPasswordFile "$root/stage4-db.password"
        } finally { $env:DC24H_DISPOSABLE_WINDOWS_FIXTURE = $priorDisposable }
    }
} finally {
    foreach ($name in 'dc24h-remote', 'dc24h-webadmin', 'dc24h-maintenance', 'dc24h-stage4', 'dc24h') {
        if (Get-Service -Name $name -ErrorAction SilentlyContinue) {
            Stop-Service -Name $name -ErrorAction SilentlyContinue
            sc.exe delete $name | Out-Null
        }
    }
    if ($QualifyRemoteWebAdmin) {
        Get-NetFirewallRule -PolicyStore PersistentStore -Name 'dc24h-remote-loopback-egress-v1' -ErrorAction SilentlyContinue |
            Remove-NetFirewallRule
        if (Test-Path -LiteralPath $eventSource) { Remove-Item -LiteralPath $eventSource }
    }
    if (!$db.HasExited) { Stop-Process -Id $db.Id }
    Remove-Item Env:MYSQL_PWD -ErrorAction SilentlyContinue
    Remove-Item Env:DC24H_API_TOKEN_FILE -ErrorAction SilentlyContinue
}
