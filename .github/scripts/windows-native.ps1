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

function Remove-Build95FixtureStage([IO.DirectoryInfo]$Stage) {
    $parent = Get-Item -LiteralPath $env:ProgramFiles -Force
    if ($parent -isnot [IO.DirectoryInfo] -or ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $Stage.Parent.FullName -ine $parent.FullName -or !(Test-QualificationFixtureStage $Stage)) {
        throw 'Unexpected Build 95 fixture staging directory'
    }

    for ($attempt = 1; ; ++$attempt) {
        try {
            # Inspect the entire tree before deleting anything. Never enumerate
            # through a reparse point or perform a recursive deletion.
            $directories = [Collections.Generic.List[IO.DirectoryInfo]]::new()
            $files = [Collections.Generic.List[IO.FileInfo]]::new()
            $directories.Add($Stage)
            for ($index = 0; $index -lt $directories.Count; ++$index) {
                $directory = $directories[$index]
                $directory.Refresh()
                if (!$directory.Exists -or ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                    throw 'Unsafe Build 95 fixture staging directory'
                }
                foreach ($entry in $directory.EnumerateFileSystemInfos()) {
                    if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                        throw 'Unsafe Build 95 fixture staging entry'
                    }
                    if ($entry -is [IO.DirectoryInfo]) { $directories.Add($entry) }
                    else { $files.Add($entry) }
                }
            }
            foreach ($file in $files) {
                Remove-Item -LiteralPath $file.FullName -Force -ErrorAction Stop
            }
            for ($index = $directories.Count - 1; $index -ge 0; --$index) {
                $directories[$index].Delete()
            }
            return
        } catch {
            $win32Error = $_.Exception.GetBaseException().HResult -band 0xffff
            if ($attempt -ge 3 -or $win32Error -notin 5, 32, 33, 145) { throw }
            Start-Sleep -Seconds $attempt
        }
    }
}

function Install-Build95Fixture([string]$Installer, [string]$Program, [string]$State, [string[]]$PreservedStages = @()) {
    $programFiles = Get-Item -LiteralPath $env:ProgramFiles -Force
    if ($programFiles -isnot [IO.DirectoryInfo] -or ($programFiles.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Unexpected Program Files directory on qualification guest'
    }
    # The pinned installer takes the same mutex on this thread. Keep other
    # installers out between its rollback and any fixture-only cleanup.
    $lock = [Threading.Mutex]::new($false, 'Global\dc24h-install-v1')
    $owned = $false
    try {
        try { $owned = $lock.WaitOne(0) } catch [Threading.AbandonedMutexException] {
            $owned = $true
            throw
        }
        if (!$owned) { throw 'Another installer is running on the qualification guest' }
        for ($attempt = 1; ; ++$attempt) {
            if ((Get-Service dc24h -ErrorAction SilentlyContinue) -or
                (Test-Path -LiteralPath $State) -or (Test-Path -LiteralPath $Program)) {
                throw 'Build 95 fixture requires no installed service, state or program'
            }
            if (Get-ChildItem -LiteralPath $programFiles.FullName -Filter 'dc24h.stage-*' -Force |
                Where-Object { $_.Name -notin $PreservedStages }) {
                throw 'Unexpected staging residue before Build 95 installation'
            }
            try {
                & $Installer
                return
            } catch {
                $win32Error = $_.Exception.GetBaseException().HResult -band 0xffff
                if ($attempt -ge 4 -or $win32Error -notin 5, 32, 33 -or
                    $_.InvocationInfo.ScriptName -ine $Installer -or
                    ([string]$_.InvocationInfo.Line).Trim() -cne '[IO.Directory]::Move($stage, $program)' -or
                    (Get-Service dc24h -ErrorAction SilentlyContinue) -or
                    (Test-Path -LiteralPath $State) -or (Test-Path -LiteralPath $Program)) {
                    throw
                }
                $residue = @(Get-ChildItem -LiteralPath $programFiles.FullName -Filter 'dc24h.stage-*' -Force |
                    Where-Object { $_.Name -notin $PreservedStages })
                if ($residue.Count -gt 1 -or ($residue.Count -eq 1 -and $residue[0] -isnot [IO.DirectoryInfo])) { throw }
                if ($residue.Count -eq 1) { Remove-Build95FixtureStage $residue[0] }
                Write-Warning "Build 95 directory publication returned Win32 error $win32Error after cleanup. Retrying installation."
                Start-Sleep -Seconds $attempt
            }
        }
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
    & ./packaging/windows/package.ps1 -Build build-win -Destination $full -Runtime $runtime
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
$configuration = & $noDbHub --config "$root/hublist.ini" --listen 127.0.0.1:1511 --max-users 256 --show-configuration
if ($LASTEXITCODE) { throw 'Windows rejected the shared configuration command or its overrides' }
$configuration = $configuration | ConvertFrom-Json
if ($configuration.mode -cne 'hub' -or $configuration.database.enabled) { throw 'Unexpected Windows configuration summary' }
$settings = @{
    adc_port = 16117; adcs_port = 16118; certificate = 'server.pem'; private_key = 'server.key'
    api_token_file = 'api.token'; tls_timeout_seconds = 1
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
$password = Get-Content -Raw "$root/db.password"
& "$bin/mariadb-install-db.exe" "--datadir=$root/data" "--password=$password" --port=16119 --silent
if ($LASTEXITCODE) { throw 'MariaDB bootstrap failed' }
$db = Start-Process "$bin/mariadbd.exe" -ArgumentList '--no-defaults', "--datadir=`"$root/data`"", '--bind-address=127.0.0.1', '--port=16119' -PassThru
try {
    $env:MYSQL_PWD = $password
    for ($i = 0; $i -lt 60; ++$i) {
        if ($db.HasExited) { throw 'MariaDB exited during startup' }
        & "$bin/mariadb.exe" --no-defaults --host=127.0.0.1 --port=16119 --user=root --execute='SELECT 1' 2>$null
        if (!$LASTEXITCODE) { break }
        Start-Sleep 1
    }
    if ($LASTEXITCODE) { throw 'MariaDB startup timed out' }
    @"
CREATE DATABASE dc24h CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;
CREATE USER 'dc24h'@'127.0.0.1' IDENTIFIED BY '$password';
GRANT ALL ON dc24h.* TO 'dc24h'@'127.0.0.1';
"@ | & "$bin/mariadb.exe" --no-defaults --host=127.0.0.1 --port=16119 --user=root
    if ($LASTEXITCODE) { throw 'Cannot prepare temporary schema' }
    Remove-Item Env:MYSQL_PWD
    $settings.database = @{ user = 'dc24h'; name = 'dc24h'; port = 16119; password_file = 'db.password' }
    $settings | ConvertTo-Json | Set-Content "$root/config.json" -Encoding utf8NoBOM
    foreach ($expected in $candidateProfile.hub_migration, 0) {
        $message = & $hub --config "$root/config.json" --migrate
        if ($LASTEXITCODE -or $message -ne "Applied migrations $expected") { throw 'Unexpected migration result' }
    }
    # Provision an Owner with the installed command and distinct private credentials.
    $owner = "$full/payload/bin/dc24h-owner.exe"
    @'
[database]
enabled = on
host = 127.0.0.1
port = 16119
name = dc24h
user = dc24h
password_file = db.password
'@ | Set-Content -LiteralPath "$root/maintenance.ini" -Encoding utf8NoBOM
    New-TestSecret "$root/owner.password"
    New-TestSecret "$root/owner.adc-password"
    [IO.File]::WriteAllText("$root/owner.adc-key", [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)).ToLowerInvariant())
    Protect-Secret "$root/owner.adc-key"
    $provisioned = & $owner --config "$root/maintenance.ini" --bootstrap WinOwner --password-file "$root/owner.password" --confirm-stopped
    if ($LASTEXITCODE -or ($provisioned | Select-Object -Last 1) -notmatch '^owner_id=[1-9]\d* owner_revision=1$') {
        throw 'Windows Owner bootstrap failed'
    }
    $enrolled = & $owner --config "$root/maintenance.ini" --hub-enroll-owner WinOwner --nickname WinOwner `
        --cid 2OAQNIXGXYDKKV5VMUWQJMEYEFQ64QPULDCLPTI --adc-key-file "$root/owner.adc-key" `
        --password-file "$root/owner.password" --adc-password-file "$root/owner.adc-password"
    if ($LASTEXITCODE -or ($enrolled | Select-Object -Last 1) -notmatch '^owner_id=[1-9]\d* owner_revision=[1-9]\d*$') {
        throw 'Windows Owner ADC enrollment failed'
    }
    npm --prefix webadmin run test:integration -- $hub $root
    if ($LASTEXITCODE) { throw 'Windows MariaDB integration failed' }

    # Occupy the default port to fail a clean installation after publication.
    # Run it in another process to close SCM handles before retrying.
    $programFiles = Get-Item -LiteralPath $env:ProgramFiles -Force
    if ($programFiles -isnot [IO.DirectoryInfo] -or ($programFiles.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        (Get-ChildItem -LiteralPath $programFiles.FullName -Filter 'dc24h.stage-*' -Force)) {
        throw 'Expected an empty staging directory baseline before the failed-installation fixture'
    }
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 1511)
    $listener.ExclusiveAddressUse = $true
    $listener.Start()
    try {
        $installFailure = Start-Process pwsh -ArgumentList '-NoProfile', '-NonInteractive', '-File', "`"$full/install.ps1`"" `
            -RedirectStandardError "$root/install-errors.txt" -Wait -PassThru
    } finally { $listener.Stop() }
    if (!$installFailure.ExitCode -or (Get-Service dc24h -ErrorAction SilentlyContinue) -or
        (Test-Path -LiteralPath $state) -or (Test-Path -LiteralPath $program)) {
        throw 'Failed first installation did not clean up'
    }
    $candidateResidue = @(Get-ChildItem -LiteralPath $programFiles.FullName -Filter 'dc24h.stage-*' -Force)
    if ($candidateResidue.Count -gt 1 -or ($candidateResidue.Count -eq 1 -and !(Test-QualificationFixtureStage $candidateResidue[0]))) {
        throw 'Unexpected staging residue from the failed-installation fixture'
    }
    # Keep any candidate scratch intact. It does not belong to a Build 95 attempt.
    $preservedStages = @($candidateResidue | ForEach-Object Name)
    Install-Build95Fixture (Convert-Path -LiteralPath "$previous/install.ps1") $program $state $preservedStages
    Stop-Service dc24h
    # Use a non-default token path and keep mutable state outside the payload.
    Move-Item -LiteralPath "$state/api.token" -Destination "$state/status.token"
    Copy-Item "$root/db.password" "$state/db.password"
    Copy-Item "$root/server.pem" "$state/adcs.pem"
    Copy-Item "$root/server.key" "$state/adcs.key"
    foreach ($secret in "$state/db.password", "$state/adcs.key") {
        icacls.exe $secret /setowner '*S-1-5-32-544' | Out-Null
        if ($LASTEXITCODE) { throw 'Cannot assign the service file owner' }
    }
    $serviceConfig = @{ adc_port = 16117; adcs_port = 16118; certificate = 'adcs.pem'; private_key = 'adcs.key';
        api_token_file = 'status.token'; database = $settings.database }
    $serviceConfig | ConvertTo-Json | Set-Content "$state/dc24h.json" -Encoding utf8NoBOM
    Start-Service dc24h
    Restart-Service dc24h
    $stateFiles = "$state/dc24h.json", "$state/status.token", "$state/db.password"
    $before = (Get-FileHash $stateFiles).Hash -join ','
    $acls = (Get-Acl -LiteralPath $stateFiles).Sddl -join ','
    $oldInventory = (Get-FileHash "$state/inventory.json").Hash
    $runningProcess = (Get-CimInstance Win32_Service -Filter "Name='dc24h'").ProcessId
    $plan = & "$full/install.ps1" -UpgradePlan | ConvertFrom-Json
    if ($plan.installed_version -cne $oldVersion -or $plan.candidate_version -cne $newVersion -or
        $plan.hub_status -cne 'Running' -or 'bin/dc24h.exe' -cnotin $plan.changed -or
        $runningProcess -ne (Get-CimInstance Win32_Service -Filter "Name='dc24h'").ProcessId -or
        $oldInventory -ne (Get-FileHash "$state/inventory.json").Hash) {
        throw 'Upgrade plan did not describe the verified payload change without changing the installed service'
    }
    $env:MYSQL_PWD = $password
    try {
        & "$bin/mariadb.exe" --no-defaults --host=127.0.0.1 --port=16119 --user=dc24h dc24h `
            --execute="INSERT INTO dc24h_accounts (name, created_at, updated_at) VALUES ('upgrade-preservation', 1, 1)"
        if ($LASTEXITCODE) { throw 'Cannot create disposable account state' }
    } finally { Remove-Item Env:MYSQL_PWD }
    # A package without Connector/C fails its service startup after the swap.
    $refused = $false
    try { & "$minimal/install.ps1" } catch { $refused = $true }
    if (!$refused -or (Get-Service dc24h).Status -ne 'Running') { throw 'Rollback failed' }
    $snapshot = & "$program/bin/dc24h.exe" --status "$state/status.token"
    if ($LASTEXITCODE -or ($snapshot | ConvertFrom-Json).server.version -ne $oldVersion -or
        (Get-FileHash $oldHub).Hash -ne (Get-FileHash "$program/bin/dc24h.exe").Hash -or
        $oldInventory -ne (Get-FileHash "$state/inventory.json").Hash -or
        $before -ne ((Get-FileHash $stateFiles).Hash -join ',') -or
        $acls -ne ((Get-Acl -LiteralPath $stateFiles).Sddl -join ',')) {
        throw 'Rollback changed the previous installation'
    }

    # A successful replacement health-checks the service and restores its previous stopped state.
    Stop-Service dc24h
    & "$full/install.ps1"
    if ((Get-Service dc24h).Status -ne 'Stopped' -or
        (Get-FileHash $hub).Hash -ne (Get-FileHash "$program/bin/dc24h.exe").Hash -or
        (Get-Content -Raw -LiteralPath "$state/inventory.json" | ConvertFrom-Json).version -ne $newVersion -or
        $before -ne ((Get-FileHash $stateFiles).Hash -join ',') -or
        $acls -ne ((Get-Acl -LiteralPath $stateFiles).Sddl -join ',')) {
        throw 'Upgrade changed service state or mutable files'
    }
    Start-Service dc24h
    $controller = "$program/bin/dc24h-service-controller.exe"
    foreach ($operation in 'status', 'restart', 'stop', 'start') {
        $oldServiceProcess = $null
        try {
            if ($operation -in 'restart', 'stop') {
                $oldProcessId = (Get-CimInstance Win32_Service -Filter "Name='dc24h'").ProcessId
                $oldServiceProcess = Get-Process -Id $oldProcessId
                $null = $oldServiceProcess.Handle
            }
            $output = & $controller $operation
            if ($LASTEXITCODE) { throw "Native service controller failed: $operation" }
            $result = $output | ConvertFrom-Json
            $expected = if ($operation -eq 'stop') { 'inactive' } else { 'active' }
            if ($result.active_state -ne $expected -or
                ($operation -eq 'status' -and (!$result.available -or $result.schema -ne 1 -or $result.unit -ne 'dc24h')) -or
                ($operation -ne 'status' -and ($result.operation -ne $operation -or $result.outcome -ne 'succeeded')) -or
                ($oldServiceProcess -and !$oldServiceProcess.HasExited)) {
                throw "Unexpected native service controller result: $operation"
            }
        } finally { if ($oldServiceProcess) { $oldServiceProcess.Dispose() } }
    }
    $env:MYSQL_PWD = $password
    try {
        $account = & "$bin/mariadb.exe" --no-defaults --host=127.0.0.1 --port=16119 --user=dc24h --batch --skip-column-names dc24h `
            --execute="SELECT name FROM dc24h_accounts WHERE name = 'upgrade-preservation'"
        if ($LASTEXITCODE -or $account -ne 'upgrade-preservation') { throw 'Upgrade changed SQL account state' }
    } finally { Remove-Item Env:MYSQL_PWD }

    $renew = "$program/maintenance/deploy-certificate.ps1"
    $invalidConfig = (Get-Content -Raw -LiteralPath "$root/leaf.cnf").Replace('CA:FALSE', 'CA:TRUE')
    Set-Content -LiteralPath "$root/ca.cnf" -Value $invalidConfig -Encoding ascii
    foreach ($profile in 'leaf', 'ca') {
        & "$runtime/openssl.exe" req -x509 -newkey rsa:2048 -nodes -days 1 -config "$root/$profile.cnf" `
          -out "$root/renewed-$profile.pem" -keyout "$root/renewed-$profile.key"
        if ($LASTEXITCODE) { throw 'Cannot create disposable renewal pair' }
        Protect-Secret "$root/renewed-$profile.pem"
        Protect-Secret "$root/renewed-$profile.key"
    }
    $pair = "$state/adcs.pem", "$state/adcs.key"
    $originalPair = (Get-FileHash $pair).Hash -join ','
    $refused = $false
    try { & $renew -CertificatePem "$root/renewed-ca.pem" -PrivateKeyPem "$root/renewed-ca.key" }
    catch { $refused = $_.Exception.Message -like '*previous certificate was restored*' }
    if (!$refused -or $originalPair -ne ((Get-FileHash $pair).Hash -join ',') -or
        (Test-Path -LiteralPath "$state/.tls-deploy-pending")) { throw 'ADCS renewal did not roll back' }
    & $renew -CertificatePem "$root/renewed-leaf.pem" -PrivateKeyPem "$root/renewed-leaf.key"
    $installedPair = (Get-FileHash $pair).Hash -join ','
    if ($originalPair -eq $installedPair -or
        $installedPair -ne ((Get-FileHash "$root/renewed-leaf.pem", "$root/renewed-leaf.key").Hash -join ',')) {
        throw 'ADCS renewal did not replace the configured pair'
    }
    '' | & "$runtime/openssl.exe" s_client -connect 127.0.0.1:16118 -servername localhost `
        -CAfile "$root/renewed-leaf.pem" -verify_hostname localhost -verify_return_error -brief -no_ign_eof
    if ($LASTEXITCODE) { throw 'ADCS is not serving the renewed leaf' }

    $env:DC24H_API_TOKEN_FILE = Join-Path $state 'status.token'
    $panel = Start-Process node -ArgumentList "`"$program/webadmin/windows-local.mjs`"" -PassThru
    try {
        Start-Sleep 2
        $status = Invoke-RestMethod 'http://127.0.0.1:5173/admin-api/v1/status'
        $html = Invoke-WebRequest 'http://127.0.0.1:5173/'
        if (!$status.database.enabled -or !$status.server.core_running -or $status.server.version -ne $newVersion -or
            $html.Content -notmatch 'data-webadmin-mode="windows-read-only"') { throw 'Missing live read-only panel' }
    } finally { if (!$panel.HasExited) { Stop-Process -Id $panel.Id } }

    Stop-Service dc24h
    $null = New-Item -ItemType Directory -Path "$state/policy"
    @'
[network]
listen = 127.0.0.1:16117
adcs_listen = 127.0.0.1:16118
[chat]
motd_file = ../motd.txt
'@ | Set-Content -LiteralPath "$state/policy/hub.ini" -Encoding utf8NoBOM
    Set-Content -LiteralPath "$state/motd.txt" -Value 'Windows recovery fixture' -Encoding utf8NoBOM
    $serviceConfig.Remove('adc_port')
    $serviceConfig.Remove('adcs_port')
    $serviceConfig.protocol_file = 'policy/hub.ini'
    $serviceConfig | ConvertTo-Json | Set-Content -LiteralPath "$state/dc24h.json" -Encoding utf8NoBOM
    & "$program/bin/dc24h.exe" --config "$state/dc24h.json" --check-config
    if ($LASTEXITCODE) { throw 'The Windows recovery fixture has invalid protocol settings' }
    $recoveryFiles = 'dc24h.json', 'status.token', 'db.password', 'adcs.pem', 'adcs.key', 'policy/hub.ini', 'motd.txt'
    $recoveryHashes = (Get-FileHash -LiteralPath @($recoveryFiles | ForEach-Object { Join-Path $state $_ })).Hash -join ','
    $backupTool = "$program/maintenance/backup.ps1"
    $archivePath = & $backupTool -Action Create -Name qualification -MariaDbBin $bin `
        -SqlUser root -SqlPasswordFile "$root/db.password"
    & $backupTool -Action Verify -Name qualification
    $scratchPort = 16120
    $scratchData = "$root/recovery-db"
    & "$bin/mariadb-install-db.exe" "--datadir=$scratchData" "--password=$password" "--port=$scratchPort" --silent
    if ($LASTEXITCODE) { throw 'Cannot prepare disposable recovery instance' }
    $scratch = Start-Process "$bin/mariadbd.exe" -ArgumentList '--no-defaults', "--datadir=`"$scratchData`"", `
        '--bind-address=127.0.0.1', "--port=$scratchPort", '--event-scheduler=OFF' -PassThru
    try {
        $env:MYSQL_PWD = $password
        for ($i = 0; $i -lt 60; ++$i) {
            if ($scratch.HasExited) { throw 'Recovery MariaDB exited during startup' }
            & "$bin/mariadb.exe" --no-defaults --host=127.0.0.1 "--port=$scratchPort" --user=root --execute='SELECT 1' 2>$null
            if (!$LASTEXITCODE) { break }
            Start-Sleep 1
        }
        if ($LASTEXITCODE) { throw 'Recovery MariaDB startup timed out' }
        & "$bin/mariadb.exe" --no-defaults --host=127.0.0.1 "--port=$scratchPort" --user=root `
            --execute='CREATE DATABASE dc24h CHARACTER SET utf8mb4 COLLATE utf8mb4_bin'
        if ($LASTEXITCODE) { throw 'Cannot prepare the empty recovery schema' }
        $restored = & $backupTool -Action Restore -Name qualification -RestoreName recovered -RestorePort $scratchPort `
            -MariaDbBin $bin -SqlUser root -SqlPasswordFile "$root/db.password"
        $account = & "$bin/mariadb.exe" --no-defaults --host=127.0.0.1 "--port=$scratchPort" --user=root `
            --batch --skip-column-names dc24h --execute="SELECT name FROM dc24h_accounts WHERE name = 'upgrade-preservation'"
        if ($LASTEXITCODE -or $account -ne 'upgrade-preservation' -or
            $recoveryHashes -ne ((Get-FileHash -LiteralPath @($recoveryFiles | ForEach-Object { Join-Path $restored $_ })).Hash -join ',') -or
            (Get-Service dc24h).Status -ne 'Stopped') { throw 'Windows backup recovery changed managed state' }

        $refused = $false
        try {
            & $backupTool -Action Restore -Name qualification -RestoreName nonempty -RestorePort $scratchPort `
                -MariaDbBin $bin -SqlUser root -SqlPasswordFile "$root/db.password"
        } catch { $refused = $_.Exception.Message -like '*empty dedicated MariaDB schema*' }
        if (!$refused) { throw 'Recovery accepted a non-empty database' }
        Add-Content -LiteralPath "$archivePath/state/status.token" -Value 'modified fixture'
        $refused = $false
        try { & $backupTool -Action Verify -Name qualification } catch { $refused = $_.Exception.Message -like '*modified backup file*' }
        if (!$refused) { throw 'Recovery accepted a modified archive' }

        # Exercise the portable DC24HBK1 codec on the same isolated MariaDB instance.
        Import-Module -Name "$program/maintenance/maintenance.psm1" -Scope Local
        $native = "$program/bin/dc24h.exe"
        $nativeDirectory = Join-Path $root 'native-backup'
        $null = New-PrivateDirectory $nativeDirectory
        $nativeArchive = Join-Path $nativeDirectory 'hub.bk'
        $nativeResult = & $native --config "$state/dc24h.json" --backup-database $nativeArchive
        if ($LASTEXITCODE -or $nativeResult -notmatch '^Database backup written bytes=[1-9][0-9]*$') {
            throw 'Windows portable database backup failed'
        }
        $binary = [IO.File]::ReadAllBytes($nativeArchive)
        if ($binary.Length -le 48 -or [Text.Encoding]::ASCII.GetString($binary, 0, 8) -cne 'DC24HBK1') {
            throw 'Windows portable database backup has an unexpected format'
        }
        $originalHash = (Get-FileHash -LiteralPath $nativeArchive).Hash
        & $native --config "$state/dc24h.json" --backup-database $nativeArchive *> $null
        if (!$LASTEXITCODE -or (Get-FileHash -LiteralPath $nativeArchive).Hash -cne $originalHash) {
            throw 'Windows portable backup overwrote an existing archive'
        }
        $connectionArguments = @('--no-defaults', '--host=127.0.0.1', "--port=$scratchPort", '--user=root')
        & "$bin/mariadb.exe" @connectionArguments '--execute=CREATE DATABASE dc24h_native_recovery CHARACTER SET utf8mb4 COLLATE utf8mb4_bin'
        if ($LASTEXITCODE) { throw 'Cannot prepare the portable recovery schema' }
        $nativeConfig = Join-Path $nativeDirectory 'restore.json'
        @{ database = @{ name = 'dc24h_native_recovery'; user = 'root'; port = $scratchPort; password_file = '../db.password' } } |
            ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $nativeConfig -Encoding utf8NoBOM
        & $native --config $nativeConfig --migrate | Out-Null
        if ($LASTEXITCODE) { throw 'Cannot migrate the empty portable recovery schema' }

        $invalidArchive = Join-Path $nativeDirectory 'modified.bk'
        $binary[$binary.Length - 1] = $binary[-1] -bxor 1
        [IO.File]::WriteAllBytes($invalidArchive, $binary)
        Set-RoleFileAcl $invalidArchive
        & $native --config $nativeConfig --restore-database $invalidArchive *> $null
        if (!$LASTEXITCODE) { throw 'Windows portable restore accepted a modified archive' }
        $broadArchive = Join-Path $nativeDirectory 'broad.bk'
        Copy-Bytes $nativeArchive $broadArchive
        Set-RoleFileAcl $broadArchive
        icacls.exe $broadArchive /grant '*S-1-1-0:(R)' | Out-Null
        if ($LASTEXITCODE) { throw 'Cannot create permissive Windows archive fixture' }
        & $native --config $nativeConfig --restore-database $broadArchive *> $null
        if (!$LASTEXITCODE) { throw 'Windows portable restore accepted an archive with a public ACL' }
        $nativeRestored = & $native --config $nativeConfig --restore-database $nativeArchive
        if ($LASTEXITCODE -or $nativeRestored -notmatch '^Database backup restored rows=[1-9][0-9]*$') {
            throw 'Windows portable database restore failed'
        }
        $accountQuery = "--execute=SELECT name FROM dc24h_accounts WHERE name='upgrade-preservation'"
        $nativeAccount = & "$bin/mariadb.exe" @connectionArguments --batch --skip-column-names dc24h_native_recovery $accountQuery
        if ($LASTEXITCODE -or $nativeAccount -cne 'upgrade-preservation') { throw 'Portable restore omitted fixture data' }
        & $native --config $nativeConfig --restore-database $nativeArchive *> $null
        if (!$LASTEXITCODE) { throw 'Portable restore accepted a non-empty schema' }
    } finally { if (!$scratch.HasExited) { Stop-Process -Id $scratch.Id } }

    # Keep Stage IV SQL changes after the upgrade and backup checks.
    New-TestSecret "$root/stage4.token"
    New-TestSecret "$root/stage4-db.password"
    New-TestSecret "$root/stage4-gateway.password"
    New-TestSecret "$root/stage4-live.token"
    $liveSettings = Join-Path $root 'stage4-live'
    $null = New-Item -ItemType Directory -Path $liveSettings
    Protect-Secret $liveSettings
    Set-Content -LiteralPath "$liveSettings/profile.txt" -Encoding utf8NoBOM -Value @('name=Windows Stage IV', 'description=', 'topic=')
    Set-Content -LiteralPath "$liveSettings/hublist.ini" -Encoding utf8NoBOM -Value @('[hublist]', 'enabled=off')
    foreach ($filename in 'profile.txt', 'hublist.ini') { Protect-Secret "$liveSettings/$filename" }
    $liveProtocol = @"
[network]
listen = 127.0.0.1:16123
adcs_listen = 127.0.0.1:16124
[hub]
profile_file = stage4-live/profile.txt
language_directory = $(Join-Path $program 'languages')
[hublist]
settings_file = stage4-live/hublist.ini
"@
    Set-Content -LiteralPath "$root/stage4-live.ini" -Encoding utf8NoBOM -Value $liveProtocol
    $liveDatabase = $settings.database.Clone()
    $liveDatabase.account_key_file = 'owner.adc-key'
    @{
        api_token_file = 'api.token'; live_token_file = 'stage4-live.token'
        protocol_file = 'stage4-live.ini'; certificate = 'server.pem'; private_key = 'server.key'; database = $liveDatabase
    } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath "$root/stage4-live.json" -Encoding utf8NoBOM
    $stage4Api = @'
[api]
enabled = on
token_file = stage4.token
'@
    $accountConfig = (Get-Content -Raw -LiteralPath "$root/maintenance.ini") + "`n" + $stage4Api
    Set-Content -LiteralPath "$root/stage4-uninitialized.ini" -Encoding utf8NoBOM -Value $accountConfig
    $accountConfig = $accountConfig.Replace('user = dc24h', 'user = dc24h_stage4_auth').Replace('password_file = db.password', 'password_file = stage4-db.password')
    Set-Content -LiteralPath "$root/stage4.ini" -Encoding utf8NoBOM -Value $accountConfig
    foreach ($filename in 'stage4.ini', 'stage4-uninitialized.ini') { Protect-Secret "$root/$filename" }
    [IO.File]::WriteAllText("$root/stage4-runtime.json", "{`"fixture`":true}`r`n")
    Protect-Secret "$root/stage4-runtime.json"
    $accounts = Join-Path $program 'bin\dc24h-account-admin.exe'
    $adcFixture = (Resolve-Path -LiteralPath 'build-win/adc_authentication_tests.exe').Path
    $previousPath = $env:PATH
    $priorDisposable = $env:DC24H_DISPOSABLE_WINDOWS_FIXTURE
    $env:PATH = "$runtime;$env:PATH"
    Push-Location webadmin
    try {
        if ($StagedPackages) { $env:DC24H_DISPOSABLE_WINDOWS_FIXTURE = '1' }
        if ($QualifyRemoteWebAdmin) {
            & "$runtime/openssl.exe" version
            if ($LASTEXITCODE) { throw 'Windows Remote WebAdmin TLS fixture requires UCRT64 OpenSSL' }
            node --import tsx --test tests/remote-windows-http.test.ts
            if ($LASTEXITCODE) { throw 'Windows Remote WebAdmin HTTPS contract failed' }
        }
        node --import tsx tests/windows-stage4-hub.ts $accounts $root $adcFixture
    } finally {
        Pop-Location
        $env:PATH = $previousPath
        $env:DC24H_DISPOSABLE_WINDOWS_FIXTURE = $priorDisposable
    }
    if ($LASTEXITCODE) { throw 'Windows Stage IV account integration failed' }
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
