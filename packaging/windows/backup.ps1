#requires -Version 7.4
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidateSet('Create', 'Verify', 'Restore')][string]$Action,
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$')][string]$Name,
    [string]$MariaDbBin,
    [string]$SqlUser,
    [string]$SqlPasswordFile,
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$')][string]$RestoreName,
    [ValidateRange(1, 65535)][int]$RestorePort,
    [ValidateRange(10, 3600)][int]$TimeoutSeconds = 600
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Import-Module -Name (Join-Path $PSScriptRoot 'maintenance.psm1') -Scope Local

if (!$IsWindows -or ![Environment]::Is64BitProcess -or
    !([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator))) {
    throw 'Run this command in elevated Windows x64 PowerShell'
}
$systemSid = 'S-1-5-18'
$adminSid = 'S-1-5-32-544'
$operatorSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$vaultSids = $systemSid, $adminSid, $operatorSid
$state = Join-Path $env:ProgramData 'dc24h'
$vault = Join-Path $env:ProgramData 'dc24h-backups'
$archive = Join-Path $vault $Name
$stage4Entries = [ordered]@{
    authority = @{ directory = 'dc24h-stage4'; files = @('maintenance.ini', 'database.password') }
    gateway = @{ directory = 'dc24h-stage4-webadmin'; files = @('stage4-runtime.json') }
    shared = @{ directory = 'dc24h-stage4-shared'; files = @('account.token') }
}

function Get-Tree([string]$Root, [string[]]$Trusted, [string]$GatewayToken, [string]$GatewaySid) {
    $entries = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
    Assert-PrivateEntry (Get-PlainPath $Root) $Trusted -GatewayTraversalSid $GatewaySid
    foreach ($entry in Get-ChildItem -LiteralPath $Root -Recurse -Force) {
        $allowed = if ($GatewayToken -and $entry.FullName -eq $GatewayToken) { $Trusted + $GatewaySid } else { $Trusted }
        Assert-PrivateEntry (Get-PlainPath $entry.FullName) $allowed
        if ($entry.PSIsContainer) { continue }
        $relative = [IO.Path]::GetRelativePath($Root, $entry.FullName).Replace('\', '/')
        $entries.Add($relative, $entry.FullName)
    }
    return ,$entries
}

function Assert-ProtocolPaths([string]$Root, [string]$ProtocolFile) {
    # Validate the external file references supported by the native INI parser.
    $directory = [IO.Path]::GetDirectoryName($ProtocolFile)
    foreach ($line in Get-Content -LiteralPath $ProtocolFile -Encoding utf8) {
        if ($line -cmatch '^\s*(name_file|profile_file|settings_file|motd_file|language_directory)\s*=\s*(.*)$') {
            $isDirectory = $Matches[1] -ceq 'language_directory'
            $null = Get-StateFile $Root ($Matches[2].Trim()) -Base $directory -Directory:$isDirectory -AllowMissing:$isDirectory
        }
    }
}

function Get-HubSettings([string]$Root) {
    $config = Read-Metadata (Join-Path $Root 'dc24h.json')
    $operatorToken = Get-StateFile $Root $config['api_token_file']
    if ($config.Contains('gateway_token_file')) {
        $gatewayToken = Get-StateFile $Root $config['gateway_token_file']
        if ($gatewayToken -eq $operatorToken) { throw 'Operator and local gateway tokens must use separate files' }
    }
    foreach ($key in 'certificate', 'private_key') {
        if ($config.Contains($key)) { $null = Get-StateFile $Root $config[$key] }
    }
    if ($config.Contains('protocol_file')) {
        $protocolFile = Get-StateFile $Root $config['protocol_file']
        Assert-ProtocolPaths $Root $protocolFile
    }
    if (!$config.Contains('database')) { return $null }
    $database = $config['database']
    if ($database -isnot [Collections.IDictionary] -or $database['name'] -cnotmatch '^[A-Za-z0-9_]{1,64}$' -or
        $database['name'] -in 'mysql', 'information_schema', 'performance_schema', 'sys') {
        throw 'Expected a dedicated MariaDB schema in dc24h.json'
    }
    $port = $database['port'] ?? 3306L
    if ($port -isnot [long] -or $port -lt 1 -or $port -gt 65535) { throw 'Invalid MariaDB port' }
    $password = Get-StateFile $Root $database['password_file']
    if ($database.Contains('account_key_file')) { $null = Get-StateFile $Root $database['account_key_file'] }
    return @{ name = $database['name']; port = $port; user = $database['user']; password = $password }
}

function Invoke-Database($Connection, [string]$Executable, [string[]]$Arguments, [string]$SqlInput) {
    $path = Join-Path $MariaDbBin $Executable
    Assert-LocalPath $path
    $start = [Diagnostics.ProcessStartInfo]::new($path)
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.RedirectStandardInput = [bool]$SqlInput
    $entry = Get-PlainPath $Connection.password
    if ($entry.PSIsContainer -or $entry.Length -gt 4096) { throw 'Invalid MariaDB password file' }
    $password = [Text.UTF8Encoding]::new($false, $true).GetString([IO.File]::ReadAllBytes($entry.FullName)) -creplace '\r?\n\z'
    if (!$password -or $password -match '[\x00-\x1f\x7f]') { throw 'Invalid MariaDB password file' }
    $start.Environment['MYSQL_PWD'] = $password
    foreach ($argument in (@('--no-defaults', '--protocol=tcp', '--host=127.0.0.1',
          "--port=$($Connection.port)", "--user=$($Connection.user)") + $Arguments)) { $start.ArgumentList.Add($argument) }
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $process = [Diagnostics.Process]::Start($start)
    $null = $start.Environment.Remove('MYSQL_PWD')
    $password = $null
    try {
        $output = $process.StandardOutput.ReadToEndAsync()
        $diagnostics = $process.StandardError.ReadToEndAsync()
        if ($SqlInput) {
            $stream = [IO.File]::OpenRead($SqlInput)
            try {
                $copy = $stream.CopyToAsync($process.StandardInput.BaseStream)
                if (!$copy.Wait($TimeoutSeconds * 1000)) { throw 'MariaDB input timed out' }
                $process.StandardInput.Close()
            } finally { $stream.Dispose() }
        }
        $remaining = [Math]::Max(0, $TimeoutSeconds * 1000 - $timer.ElapsedMilliseconds)
        if (!$process.WaitForExit([int]$remaining)) { throw 'MariaDB operation timed out' }
        $null = $diagnostics.GetAwaiter().GetResult()
        if ($process.ExitCode) { throw "MariaDB operation failed (exit $($process.ExitCode))" }
        return $output.GetAwaiter().GetResult().TrimEnd([char[]]"`r`n")
    } finally {
        if (!$process.HasExited) { $process.Kill($true); $null = $process.WaitForExit(5000) }
        $process.Dispose()
    }
}

function Get-Connection($Database, [int]$Port, [string[]]$Trusted) {
    if (!$MariaDbBin -or ![IO.Path]::IsPathFullyQualified($MariaDbBin)) { throw 'Specify an absolute -MariaDbBin path' }
    if ([bool]$SqlUser -ne [bool]$SqlPasswordFile) { throw 'Specify both -SqlUser and -SqlPasswordFile' }
    $user = if ($SqlUser) { $SqlUser } else { $Database.user }
    if (!$user -or $user -match '[\x00-\x1f\x7f]' -or $user.Length -gt 128) { throw 'Invalid MariaDB user' }
    $password = if ($SqlPasswordFile) { [IO.Path]::GetFullPath($SqlPasswordFile) } else { $Database.password }
    Assert-LocalPath $password
    Assert-PrivateEntry (Get-PlainPath $password) $Trusted
    return @{ name = $Database.name; port = $Port; user = $user; password = $password }
}

function Read-Database($Connection, [string]$Sql) {
    return Invoke-Database $Connection 'mariadb.exe' @('--connect-timeout=5', '--batch', '--skip-column-names',
        "--database=$($Connection.name)", "--execute=$Sql")
}

function Get-DatabaseProfile($Connection) {
    $query = 'SELECT @@version,@@character_set_database,@@collation_database'
    $parts = (Read-Database $Connection $query).Split("`t")
    if ($parts.Length -ne 3 -or $parts[0] -notmatch 'MariaDB' -or
        $parts[1] -cnotmatch '^[a-zA-Z0-9_]+$' -or $parts[2] -cnotmatch '^[a-zA-Z0-9_]+$') {
        throw 'Cannot determine MariaDB schema settings'
    }
    return @{ name = $Connection.name; version = $parts[0]; character_set = $parts[1]; collation = $parts[2] }
}

function Get-Ledger($Connection) {
    $query = 'SELECT version,name,checksum,state FROM dc24h_schema_migrations ORDER BY version'
    $ledger = Read-Database $Connection $query
    if (!$ledger) { throw 'Expected a populated hub migration ledger' }
    $rows = $ledger -split '\r?\n'
    if ($rows | Where-Object { !$_.EndsWith("`tapplied", [StringComparison]::Ordinal) }) {
        throw 'Hub migration ledger contains unapplied changes'
    }
    return $rows -join "`n"
}

function Assert-OfflineHub {
    if ((Get-Service -Name dc24h).Status -ne 'Stopped') { throw 'Stop the installed dc24h service before creating the backup' }
    $service = Get-CimInstance Win32_Service -Filter "Name='dc24h'"
    $program = Join-Path $env:ProgramFiles 'dc24h'
    $command = '"{0}\bin\dc24h.exe" --service --config "{1}\dc24h.json"' -f $program, $state
    if ($service.StartName -ne 'NT SERVICE\dc24h' -or $service.PathName -ne $command -or $service.ProcessId) {
        throw 'Expected the stopped, managed dc24h Windows service'
    }
    foreach ($name in 'dc24h-stage4', 'dc24h-webadmin') {
        $optional = Get-CimInstance Win32_Service -Filter "Name='$name'"
        if ($optional -and ($optional.State -ne 'Stopped' -or $optional.ProcessId)) {
            throw "Stop $name before creating the backup"
        }
    }
}

function Get-Stage4State($HubDatabase) {
    $sources = [ordered]@{}
    $authority = Get-CimInstance Win32_Service -Filter "Name='dc24h-stage4'"
    $gateway = Get-CimInstance Win32_Service -Filter "Name='dc24h-webadmin'"
    if (!$authority -and !$gateway) { return $sources }
    if (!$authority -or !$gateway -or $authority.StartName -ne 'NT SERVICE\dc24h-stage4' -or
        $gateway.StartName -ne 'NT SERVICE\dc24h-webadmin') { throw 'Expected both managed Stage IV Windows services' }
    $authoritySid = [Security.Principal.NTAccount]::new($authority.StartName).Translate([Security.Principal.SecurityIdentifier]).Value
    $gatewaySid = [Security.Principal.NTAccount]::new($gateway.StartName).Translate([Security.Principal.SecurityIdentifier]).Value
    $expected = @{
        authority = $vaultSids + $authoritySid
        gateway = $vaultSids + $gatewaySid
        shared = $vaultSids + $authoritySid + $gatewaySid
    }
    foreach ($role in $stage4Entries.Keys) {
        $folder = Join-Path $env:ProgramData $stage4Entries[$role].directory
        Assert-LocalPath $folder
        Assert-PrivateEntry (Get-PlainPath $folder) $expected[$role]
        foreach ($name in $stage4Entries[$role].files) {
            $file = Get-PlainPath (Join-Path $folder $name)
            Assert-PrivateEntry $file $expected[$role]
            if ($file.PSIsContainer) { throw 'Expected a Stage IV configuration file' }
            $sources["$role/$name"] = $file.FullName
        }
    }
    $maintenance = Read-MaintenanceDatabase $sources['authority/maintenance.ini']
    $runtime = Read-Metadata $sources['gateway/stage4-runtime.json']
    Assert-Stage4Database $HubDatabase $maintenance $runtime
    return $sources
}

function Assert-Archive([string]$Root) {
    $files = Get-Tree $Root $vaultSids
    $manifest = Read-Metadata (Join-Path $Root 'backup.json')
    if (!$files.Remove('backup.json') -or $manifest['schema'] -ne 1 -or $manifest['platform'] -cne 'windows-x64' -or
        $manifest['files'] -isnot [Collections.IDictionary] -or $manifest.files.Count -ne $files.Count -or
        ($manifest.Contains('stage4') -and $manifest['stage4'] -isnot [bool]) -or
        !$files.ContainsKey('state/dc24h.json') -or !$files.ContainsKey('state/inventory.json')) {
        throw 'Invalid backup inventory'
    }
    $sidecars = @{}
    if ($manifest['stage4'] -eq $true) {
        foreach ($role in $stage4Entries.Keys) {
            foreach ($name in $stage4Entries[$role].files) {
                $key = "stage4/$role/$name"
                if (!$files.ContainsKey($key)) { throw 'Incomplete Stage IV backup' }
                $sidecars[$key] = $true
            }
        }
    }
    foreach ($key in $files.Keys) {
        if ($key -cne 'database.sql' -and !$key.StartsWith('state/', [StringComparison]::Ordinal) -and !$sidecars.ContainsKey($key)) {
            throw 'Unexpected backup file'
        }
        if (!$manifest.files.Contains($key) -or $manifest.files[$key] -cne (Get-Hash $files[$key])) {
            throw "Missing or modified backup file $key"
        }
    }
    $settings = Get-HubSettings (Join-Path $Root 'state')
    if ($files.ContainsKey('database.sql') -ne [bool]$settings -or [bool]$manifest['database'] -ne [bool]$settings -or
        ($settings -and ($manifest.database.name -cne $settings.name -or !$manifest.database.ledger))) {
        throw 'MariaDB dump and saved configuration do not match'
    }
    if ($manifest['stage4'] -eq $true) {
        $maintenance = Read-MaintenanceDatabase $files['stage4/authority/maintenance.ini']
        $runtime = Read-Metadata $files['stage4/gateway/stage4-runtime.json']
        Assert-Stage4Database $settings $maintenance $runtime
    }
    return $manifest
}

function Restore-Stage4Files([string]$Archive, [string]$Destination) {
    $sidecars = Join-Path $Destination '.stage4-state'
    if (Test-Path -LiteralPath $sidecars) { throw 'The state archive uses the reserved Stage IV recovery directory' }
    $sidecarFiles = Get-Tree (Join-Path $Archive 'stage4') $vaultSids
    foreach ($key in $sidecarFiles.Keys) { Copy-Bytes $sidecarFiles[$key] (Join-Path $sidecars $key) }
}

if ($Action -eq 'Restore' -and (!$RestoreName -or $Name -eq $RestoreName)) {
    throw 'Select a fresh -RestoreName for the staged state directory'
}
if ($Action -in 'Create', 'Restore' -and !$PSCmdlet.ShouldProcess($archive, $Action)) { return }
$lock = [Threading.Mutex]::new($false, 'Global\dc24h-install-v1')
$owned = $false
$stage = $null
try {
    try { $owned = $lock.WaitOne(0) } catch [Threading.AbandonedMutexException] {
        $owned = $true
        throw 'A previous maintenance process ended unexpectedly. Inspect the installation before resuming.'
    }
    if (!$owned) { throw 'Another dc24h installer or maintenance process is running' }
    Assert-LocalPath ([IO.Path]::GetFullPath($env:ProgramData))
    if ($Action -eq 'Create' -and !(Test-Path -LiteralPath $vault)) { New-PrivateDirectory $vault }
    Assert-PrivateEntry (Get-PlainPath $vault) $vaultSids

    if ($Action -eq 'Create') {
        if (Test-Path -LiteralPath $archive) { throw 'Select an unused backup name' }
        Assert-OfflineHub
        if (Get-ChildItem -LiteralPath $state -Directory -Force -Filter '.tls-*') {
            throw 'Resolve the interrupted ADCS deployment and clear its temporary files before backup'
        }
        $serviceSid = [Security.Principal.NTAccount]::new('NT SERVICE\dc24h').Translate([Security.Principal.SecurityIdentifier]).Value
        $stateSids = $vaultSids + $serviceSid
        $gatewaySid = Get-GatewaySid
        Assert-PrivateEntry (Get-PlainPath $state) $stateSids -GatewayTraversalSid $gatewaySid
        $configFile = Get-StateFile $state 'dc24h.json'
        Assert-PrivateEntry (Get-PlainPath $configFile) $stateSids
        $configuration = Read-Metadata $configFile
        $gatewayToken = $null
        if ($configuration.Contains('gateway_token_file')) {
            $gatewayToken = Get-StateFile $state $configuration['gateway_token_file']
            if (!$gatewaySid) { throw 'The configured gateway token requires the Windows WebAdmin account' }
        }
        $files = Get-Tree $state $stateSids $gatewayToken $gatewaySid
        $settings = Get-HubSettings $state
        $stage4State = Get-Stage4State $settings
        $stage = Join-Path $vault ('.staged-' + [guid]::NewGuid().ToString('N'))
        New-PrivateDirectory $stage
        $stateCopy = Join-Path $stage 'state'
        foreach ($key in $files.Keys) { Copy-Bytes $files[$key] (Join-Path $stateCopy $key) }
        foreach ($key in $stage4State.Keys) { Copy-Bytes $stage4State[$key] (Join-Path $stage "stage4/$key") }
        $database = $null
        if ($settings) {
            $connection = Get-Connection $settings $settings.port $stateSids
            $database = Get-DatabaseProfile $connection
            $enabledEvents = Read-Database $connection @'
SELECT COUNT(*) FROM information_schema.EVENTS
 WHERE EVENT_SCHEMA=DATABASE() AND STATUS='ENABLED' AND @@event_scheduler='ON'
'@
            if ($enabledEvents -cne '0') { throw 'Disable active MariaDB events in the source schema before backup' }
            $database['ledger'] = Get-Ledger $connection
            $dumpPath = Join-Path $stage 'database.sql'
            $null = Invoke-Database $connection 'mariadb-dump.exe' @('--single-transaction', '--skip-lock-tables',
                '--skip-add-locks', '--skip-add-drop-table', '--no-tablespaces', '--routines', '--events', '--triggers', '--hex-blob',
                "--result-file=$dumpPath", $connection.name)
            if (!(Get-Item -LiteralPath $dumpPath).Length -or (Get-Ledger $connection) -cne $database.ledger) {
                throw 'MariaDB schema changed while the backup was being created'
            }
        }
        Assert-OfflineHub
        $hashes = [ordered]@{}
        $stagedFiles = Get-Tree $stage $vaultSids
        foreach ($key in ($stagedFiles.Keys | Sort-Object -CaseSensitive)) { $hashes[$key] = Get-Hash $stagedFiles[$key] }
        [ordered]@{ schema = 1; platform = 'windows-x64'; created_at = [DateTimeOffset]::UtcNow.ToString('O');
            database = $database; stage4 = [bool]$stage4State.Count; files = $hashes } | ConvertTo-Json -Depth 6 |
            Set-Content -LiteralPath (Join-Path $stage 'backup.json') -Encoding utf8NoBOM
        $null = Assert-Archive $stage
        [IO.Directory]::Move($stage, $archive)
        Write-Output $archive
        return
    }

    $manifest = Assert-Archive $archive
    if ($Action -eq 'Verify') { Write-Output "Verified $archive"; return }
    $restored = Join-Path $vault $RestoreName
    if (Test-Path -LiteralPath $restored) { throw 'Select an unused restore name' }
    $archiveState = Join-Path $archive 'state'
    $settings = Get-HubSettings $archiveState
    $stage = Join-Path $vault ('.staged-' + [guid]::NewGuid().ToString('N'))
    New-PrivateDirectory $stage
    $files = Get-Tree $archiveState $vaultSids
    foreach ($key in $files.Keys) { Copy-Bytes $files[$key] (Join-Path $stage $key) }
    if ($manifest['stage4'] -eq $true) { Restore-Stage4Files $archive $stage }
    if ($settings) {
        if (!$RestorePort) { throw 'Specify the empty restore instance with -RestorePort' }
        $connection = Get-Connection $settings $RestorePort $vaultSids
        $target = Get-DatabaseProfile $connection
        if ($target.character_set -cne $manifest.database.character_set -or $target.collation -cne $manifest.database.collation) {
            throw 'The target MariaDB schema must have matching character set and collation'
        }
        if ((Read-Database $connection 'SELECT @@event_scheduler') -notin 'OFF', 'DISABLED') {
            throw 'Disable the event scheduler on the disposable restore instance'
        }
        $items = Read-Database $connection @'
SELECT (SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE())
     + (SELECT COUNT(*) FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA=DATABASE())
     + (SELECT COUNT(*) FROM information_schema.EVENTS WHERE EVENT_SCHEMA=DATABASE())
'@
        if ($items -cne '0') { throw 'The restore target must be an empty dedicated MariaDB schema' }
        try {
            $null = Invoke-Database $connection 'mariadb.exe' @('--connect-timeout=5', '--binary-mode', "--database=$($connection.name)") `
                (Join-Path $archive 'database.sql')
            if ((Get-Ledger $connection) -cne $manifest.database.ledger) { throw 'The restored migration ledger differs' }
        } catch { throw "Restore failed: $($_.Exception.Message). Inspect the isolated target before retrying." }
    }
    [IO.Directory]::Move($stage, $restored)
    Write-Output $restored
} finally {
    if ($stage -and (Test-Path -LiteralPath $stage)) { Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction Continue }
    if ($owned) { $lock.ReleaseMutex() }
    $lock.Dispose()
}
