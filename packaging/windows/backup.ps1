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
$remoteFiles = @('mfa.json', 'replay.jsonl', 'audit.jsonl', 'passkeys.json', 'rate-limits.json')
$hubTokenRoles = [ordered]@{
    gateway_token_file = 'dc24h-webadmin'
    live_token_file = 'dc24h-stage4'
    remote_token_file = 'dc24h-remote'
}

function Assert-RoleToken([string]$Path, [string[]]$Readers) {
    $item = Get-PlainPath $Path
    Assert-PrivateEntry $item ($vaultSids + $Readers)
    if ($item.PSIsContainer -or $item.Length -notin 64..66 -or
        [IO.File]::ReadAllText($item.FullName) -cnotmatch '^[0-9a-fA-F]{64}(?:\r?\n)?\z') {
        throw 'Invalid private service token'
    }
    $acl = Get-Acl -LiteralPath $Path
    if (!$acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $vaultSids) {
        throw 'Unexpected service token protection or owner'
    }
    $read = [int]([Security.AccessControl.FileSystemRights]'Read,Synchronize')
    $required = [int]([Security.AccessControl.FileSystemRights]'ReadData,ReadPermissions')
    $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
    foreach ($sid in $Readers) {
        $mask = 0
        foreach ($ace in $descriptor.DiscretionaryAcl) {
            if ($ace.SecurityIdentifier.Value -ne $sid -or $ace.AceType -ne 'AccessAllowed') { continue }
            if ($ace.AccessMask -band (-bnot $read)) { throw 'A service token reader has write access' }
            $mask = $mask -bor $ace.AccessMask
        }
        if (($mask -band $required) -ne $required) { throw 'Missing service token reader' }
    }
}

function Get-Tree([string]$Root, [string[]]$Trusted, [Collections.IDictionary]$RoleTokens, [string[]]$TraversalSids) {
    $entries = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
    Assert-PrivateEntry (Get-PlainPath $Root) $Trusted -GatewayTraversalSid $TraversalSids
    foreach ($entry in Get-ChildItem -LiteralPath $Root -Recurse -Force) {
        $item = Get-PlainPath $entry.FullName
        if ($RoleTokens -and $RoleTokens.Contains($entry.FullName)) { Assert-RoleToken $entry.FullName $RoleTokens[$entry.FullName] }
        else { Assert-PrivateEntry $item $Trusted }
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
    $tokens = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $null = $tokens.Add($operatorToken)
    foreach ($key in $hubTokenRoles.Keys) {
        if ($config.Contains($key) -and !$tokens.Add((Get-StateFile $Root $config[$key]))) {
            throw 'Service tokens must use separate files'
        }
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

function Test-MaintenanceBackupFile([string]$Path) {
    return $Path -cin 'certificate-sources.json', 'configuration.previous.json', 'public-proxy.json' -or
        $Path -cmatch '^certificates/(hub|webadmin|public-webadmin)/(custom|acme/[A-Za-z0-9][A-Za-z0-9_.-]{0,127}(?<!\.))/(certificate|key)\.pem$'
}

function Assert-RemoteRuntime($Runtime) {
    if ($Runtime['limiterKey'] -cnotmatch '^[0-9a-f]{64}$' -or
        ($Runtime.Contains('incidentJournal') -and $Runtime['incidentJournal'] -isnot [bool])) {
        throw 'Invalid private Remote WebAdmin runtime settings'
    }
}

function Assert-RecordedRolePath($Value, [string]$Folder, [string]$Name) {
    if ($Value -isnot [string] -or $Value -notmatch '^[A-Za-z]:\\' -or
        !$Value.EndsWith("\$Folder\$Name", [StringComparison]::OrdinalIgnoreCase) -or
        $Value.Substring(2) -match '[:\x00-\x1f]' -or $Value -match '\\\.{1,2}\\') {
        throw 'Unexpected recorded service token path'
    }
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

. (Join-Path $PSScriptRoot 'backup-archive.ps1')

if ($Action -eq 'Restore' -and (!$RestoreName -or $Name -eq $RestoreName)) {
    throw 'Select a fresh -RestoreName for the staged state directory'
}
if ($Action -in 'Create', 'Restore' -and !$PSCmdlet.ShouldProcess($archive, $Action)) { return }
$lock = [Threading.Mutex]::new($false, 'Global\dc24h-install-v1')
$owned = $false
$stage = $null
$script:remoteLease = $null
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
        $traversals = @($hubTokenRoles.Values | ForEach-Object { Get-RoleSid $_ } | Where-Object { $_ })
        Assert-PrivateEntry (Get-PlainPath $state) $stateSids -GatewayTraversalSid $traversals
        $configFile = Get-StateFile $state 'dc24h.json'
        Assert-PrivateEntry (Get-PlainPath $configFile) $stateSids
        $configuration = Read-Metadata $configFile
        $tokens = [ordered]@{}
        foreach ($key in $hubTokenRoles.Keys) {
            if (!$configuration.Contains($key)) { continue }
            $peer = Get-RoleSid $hubTokenRoles[$key]
            if (!$peer) { throw 'The configured private token requires its Windows service account' }
            $path = Get-StateFile $state $configuration[$key]
            $tokens.Add($path, @($serviceSid, $peer))
        }
        $files = Get-Tree $state $stateSids $tokens $traversals
        $settings = Get-HubSettings $state
        $stage4State = Get-Stage4State $settings $configuration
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
    if ($script:remoteLease) { $script:remoteLease.Dispose() }
    if ($stage -and (Test-Path -LiteralPath $stage)) { Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction Continue }
    if ($owned) { $lock.ReleaseMutex() }
    $lock.Dispose()
}
