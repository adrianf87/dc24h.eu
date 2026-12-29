#requires -Version 7.4
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module -Name (Join-Path $PSScriptRoot 'maintenance.psm1') -Scope Local

function Assert-SetupFields($Value, [string[]]$Fields) {
    if ($Value -isnot [Collections.IDictionary] -or $Value.Count -ne $Fields.Count) {
        throw 'Unexpected fields in the Windows setup configuration'
    }
    foreach ($key in $Value.Keys) {
        if ($key -cnotin $Fields) { throw 'Unexpected field in the Windows setup configuration' }
    }
}

function Get-SetupInputFile($Setup, $Value, [int]$MaxBytes) {
    $path = Get-StateFile $Setup.Source $Value
    Assert-LocalPath $path
    $file = Get-PlainPath $path
    Assert-PrivateEntry $file $Setup.Administrators
    if ($file.Length -lt 1 -or $file.Length -gt $MaxBytes) { throw 'Invalid Windows setup input file size' }
    return $path
}

function Read-WindowsSetup([string]$Path) {
    $path = [IO.Path]::GetFullPath($Path)
    Assert-LocalPath $path
    $source = [IO.Path]::GetDirectoryName($path)
    $administrators = @('S-1-5-18', 'S-1-5-32-544', [Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
    Assert-PrivateEntry (Get-PlainPath $source) $administrators
    $setup = @{
        Source = $source; Administrators = $administrators
        CreatedDatabase = $false; CreatedUsers = [Collections.Generic.List[string]]::new()
        Published = [Collections.Generic.List[string]]::new()
        CompanionServices = @()
        Scratch = $null
    }
    $config = Read-Metadata (Get-SetupInputFile $setup ([IO.Path]::GetFileName($path)) 65536)
    Assert-SetupFields $config @('mariadb_bin', 'database', 'protocol_file', 'certificate', 'private_key',
        'webadmin_runtime', 'webadmin_owner', 'hub_owner')

    $database = $config['database']
    Assert-SetupFields $database @('name', 'port', 'admin_user', 'admin_password_file', 'hub_user', 'authority_user', 'gateway_user')
    if ($database['name'] -cnotmatch '^[a-z][a-z0-9_]{0,26}$' -or
        $database['name'] -in 'mysql', 'information_schema', 'performance_schema', 'sys', 'dc24h_stage4_test' -or
        $database['port'] -isnot [long] -or $database['port'] -lt 1 -or $database['port'] -gt 65535 -or
        $database['admin_user'] -cnotmatch '^[a-zA-Z0-9_]{1,128}$') { throw 'Invalid MariaDB setup configuration' }
    $users = @($database['hub_user'], $database['authority_user'], $database['gateway_user'])
    foreach ($user in $users) {
        if ($user -cnotmatch '^[a-z][a-z0-9_]{0,26}$' -or
            $user -in 'root', 'mysql', 'mariadb', 'admin', $database['admin_user']) { throw 'Invalid MariaDB service identity' }
    }
    if (@($users | Sort-Object -Unique).Count -ne 3 -or $users[2] -cnotmatch '_production$') {
        throw 'Specify three distinct MariaDB service identities and a production gateway identity'
    }
    $database['admin_password_file'] = Get-SetupInputFile $setup $database['admin_password_file'] 1024
    $setup.Database = $database
    $mariaDbBin = $config['mariadb_bin']
    if ($mariaDbBin -isnot [string] -or ![IO.Path]::IsPathFullyQualified($mariaDbBin)) {
        throw 'Specify the absolute directory of the MariaDB client'
    }
    $setup.Client = [IO.Path]::Combine([IO.Path]::GetFullPath($mariaDbBin), 'mariadb.exe')
    $setup.Node = Join-Path $env:ProgramFiles 'nodejs/node.exe'
    Assert-LocalPath $setup.Client
    Assert-LocalPath $setup.Node

    $setup.Protocol = Get-SetupInputFile $setup $config['protocol_file'] 65536
    $setup.Certificate = Get-SetupInputFile $setup $config['certificate'] 1048576
    $setup.Key = Get-SetupInputFile $setup $config['private_key'] 65536
    $setup.Runtime = Read-Metadata (Get-SetupInputFile $setup $config['webadmin_runtime'] 65536)
    if ($setup.Runtime['activation'] -cne 'OWNER_WEBADMIN_PUBLIC_ACTIVATION_GO' -or
        $setup.Runtime['environment'] -cne 'production' -or $setup.Runtime.Contains('externalDatabase')) {
        throw 'Authorize production Stage IV activation in the private WebAdmin runtime configuration'
    }

    $webOwner = $config['webadmin_owner']
    $hubOwner = $config['hub_owner']
    Assert-SetupFields $webOwner @('name', 'email_file', 'password_file')
    Assert-SetupFields $hubOwner @('name', 'nickname', 'cid', 'password_file', 'adc_password_file')
    if ($webOwner['name'] -isnot [string] -or !$webOwner['name'] -or $hubOwner['name'] -isnot [string] -or
        !$hubOwner['name'] -or $hubOwner['name'] -eq $webOwner['name'] -or !$hubOwner['nickname'] -or
        $hubOwner['cid'] -cnotmatch '^[A-Z2-7]{39}$') { throw 'Specify separate WebAdmin and Hub Owners and a Hub Owner CID' }
    $webOwner['password_file'] = Get-SetupInputFile $setup $webOwner['password_file'] 4096
    $webOwner['email_file'] = Get-SetupInputFile $setup $webOwner['email_file'] 512
    $hubOwner['password_file'] = Get-SetupInputFile $setup $hubOwner['password_file'] 4096
    $hubOwner['adc_password_file'] = Get-SetupInputFile $setup $hubOwner['adc_password_file'] 4096
    $secrets = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($file in $webOwner['password_file'], $hubOwner['password_file'], $hubOwner['adc_password_file']) {
        $value = [IO.File]::ReadAllText($file) -creplace '\r?\n\z'
        if (!$value -or !$secrets.Add($value)) { throw 'Use distinct passwords for the Owner accounts and ADCS enrollment' }
    }
    $setup.WebOwner = $webOwner
    $setup.HubOwner = $hubOwner
    return $setup
}

function Invoke-SetupProgram([string]$Path, [string[]]$Arguments, [string]$Operation,
    [string]$InputText = '', [string]$DatabasePassword = '') {
    $start = [Diagnostics.ProcessStartInfo]::new($Path)
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.StandardInputEncoding = [Text.UTF8Encoding]::new($false)
    $null = $start.Environment.Remove('MYSQL_PWD')
    if ($DatabasePassword) { $start.Environment['MYSQL_PWD'] = $DatabasePassword }
    foreach ($argument in $Arguments) { $start.ArgumentList.Add($argument) }
    try { $process = [Diagnostics.Process]::Start($start) }
    finally { $null = $start.Environment.Remove('MYSQL_PWD') }
    try {
        $output = $process.StandardOutput.ReadToEndAsync()
        $errors = $process.StandardError.ReadToEndAsync()
        if ($InputText -and !$process.StandardInput.WriteAsync($InputText).Wait(10000)) { throw "$Operation input timed out" }
        $process.StandardInput.Close()
        if (!$process.WaitForExit(60000)) { throw "$Operation timed out" }
        $null = $errors.GetAwaiter().GetResult()
        if ($process.ExitCode) { throw "$Operation failed (exit $($process.ExitCode))" }
        return $output.GetAwaiter().GetResult().Trim()
    } finally {
        if (!$process.HasExited) { $process.Kill($true); $null = $process.WaitForExit(5000) }
        $process.Dispose()
    }
}

function Invoke-SetupSql($Setup, [string]$Sql, [string]$Operation) {
    $db = $Setup.Database
    $password = [Text.UTF8Encoding]::new($false, $true).GetString(
        [IO.File]::ReadAllBytes($db['admin_password_file'])) -creplace '\r?\n\z'
    if (!$password -or $password -match '[\x00-\x1f\x7f]') { throw 'Invalid MariaDB administrator password file' }
    return Invoke-SetupProgram $Setup.Client @('--no-defaults', '--protocol=tcp', '--host=127.0.0.1',
        "--port=$($db['port'])", "--user=$($db['admin_user'])", '--connect-timeout=5', '--skip-reconnect',
        '--batch', '--skip-column-names') $Operation ($Sql + [Environment]::NewLine) $password
}

function Get-RandomSetupSecret {
    return [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)).ToLowerInvariant()
}

function Get-SetupSchemaIdentifier($Setup) {
    return '{0}{1}{0}' -f [char]0x60, $Setup.Database['name']
}

function Get-SetupDatabaseIni($Database, [string]$User, [string]$PasswordFile) {
    return (@('[database]', 'enabled = on', 'host = 127.0.0.1', "port = $($Database['port'])",
        "name = $($Database['name'])", "user = $User", "password_file = $PasswordFile") -join [Environment]::NewLine)
}

function New-WindowsSetupState($Setup, [string]$Payload) {
    $root = Join-Path $env:ProgramData ('dc24h-bootstrap-' + [guid]::NewGuid().ToString('N'))
    $Setup.Scratch = $root
    New-PrivateDirectory $root
    $state = Join-Path $root 'hub'
    New-PrivateDirectory $state
    $Setup.HubState = $state
    Copy-Bytes $Setup.Protocol "$state/protocol.ini"
    Copy-Bytes $Setup.Certificate "$state/certificate.pem"
    Copy-Bytes $Setup.Key "$state/certificate.key"
    foreach ($name in 'adc.key', 'api.token', 'database.password') {
        [IO.File]::WriteAllText((Join-Path $state $name), (Get-RandomSetupSecret))
    }
    $db = $Setup.Database
    $settings = @{
        protocol_file = 'protocol.ini'; certificate = 'certificate.pem'; private_key = 'certificate.key'
        api_token_file = 'api.token'
        database = @{ name = $db['name']; user = $db['hub_user']; port = $db['port']
            password_file = 'database.password'; account_key_file = 'adc.key' }
    }
    [IO.File]::WriteAllText("$state/dc24h.json", ($settings | ConvertTo-Json -Depth 4))
    [IO.File]::WriteAllText("$root/admin.ini", (Get-SetupDatabaseIni $db $db['admin_user'] $db['admin_password_file']))
    [IO.File]::WriteAllText("$root/authority.ini", (Get-SetupDatabaseIni $db $db['authority_user'] 'authority.password'))
    [IO.File]::WriteAllText("$root/authority.password", (Get-RandomSetupSecret))
    $runtime = $Setup.Runtime
    $runtime['host'] = '127.0.0.1'
    $runtime['port'] = $db['port']
    $runtime['database'] = $db['name']
    $runtime['user'] = $db['gateway_user']
    $runtime['password'] = Get-RandomSetupSecret
    $runtime['key'] = Get-RandomSetupSecret
    $runtimeText = $runtime | ConvertTo-Json -Depth 16
    if ([Text.Encoding]::UTF8.GetByteCount($runtimeText) -gt 64512) { throw 'Stage IV runtime configuration is too large' }
    $runtimeFile = Join-Path $root 'webadmin-runtime.json'
    [IO.File]::WriteAllText($runtimeFile, $runtimeText)
    $null = Invoke-SetupProgram "$Payload/bin/dc24h.exe" @('--config', "$state/dc24h.json", '--check-config') 'Hub configuration validation'
    $null = Invoke-SetupProgram $Setup.Node @("$Payload/webadmin/windows-stage4.mjs", '--check-setup',
        $runtimeFile, (Join-Path $Payload 'bin')) 'Stage IV configuration validation'
}

function Initialize-WindowsSetup($Setup, [string]$Payload) {
    $db = $Setup.Database
    $name = $db['name']
    $users = @($db['hub_user'], $db['authority_user'], $db['gateway_user'])
    $quotedUsers = ($users | ForEach-Object { "'$_'" }) -join ','
    $sql = "SELECT COUNT(*) FROM mysql.user WHERE User IN ($quotedUsers);"
    if ((Invoke-SetupSql $Setup $sql 'MariaDB service identity preflight') -cne '0') {
        throw 'Use new MariaDB service identities for Windows setup'
    }
    $identifier = Get-SetupSchemaIdentifier $Setup
    $null = Invoke-SetupSql $Setup "CREATE DATABASE $identifier CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;" 'MariaDB schema creation'
    $Setup.CreatedDatabase = $true
    $root = $Setup.Scratch
    $state = $Setup.HubState
    $passwords = @([IO.File]::ReadAllText("$state/database.password"),
        [IO.File]::ReadAllText("$root/authority.password"), $Setup.Runtime['password'])
    for ($index = 0; $index -lt $users.Length; ++$index) {
        $user = $users[$index]
        $null = Invoke-SetupSql $Setup "CREATE USER '$user'@'127.0.0.1' IDENTIFIED BY '$($passwords[$index])';" 'MariaDB service identity creation'
        $Setup.CreatedUsers.Add($user)
    }
    $null = Invoke-SetupProgram "$Payload/bin/dc24h.exe" @('--config', "$root/admin.ini", '--migrate') 'Native database migration'
    $databaseRequest = @{
        database = $name; port = $db['port']
        admin = @{ user = $db['admin_user']; password = ([IO.File]::ReadAllText($db['admin_password_file']) -creplace '\r?\n\z') }
        hub = @{ user = $users[0]; password = $passwords[0] }
        authority = @{ user = $users[1]; password = $passwords[1] }
        gateway = @{ user = $users[2]; password = $passwords[2] }
    } | ConvertTo-Json -Depth 4 -Compress
    $null = Invoke-SetupProgram $Setup.Node @("$Payload/webadmin/windows-stage4-database.mjs") 'WebAdmin migrations and SQL grants' $databaseRequest

    $web = $Setup.WebOwner
    $hub = $Setup.HubOwner
    $tool = "$Payload/bin/dc24h-owner.exe"
    $base = @('--config', "$root/admin.ini")
    $result = Invoke-SetupProgram $tool ($base + @('--stage4-bootstrap', $web['name'], '--password-file',
        $web['password_file'], '--email-file', $web['email_file'], '--confirm-stopped')) 'WebAdmin Owner bootstrap'
    if ($result -cnotmatch '\Aowner_id=([1-9][0-9]*) owner_revision=1\z') { throw 'Missing WebAdmin Owner account ID' }
    $Setup.WebOwnerId = $Matches[1]
    $null = Invoke-SetupProgram $tool ($base + @('--bootstrap', $hub['name'], '--password-file',
        $hub['password_file'], '--confirm-stopped')) 'Hub Owner bootstrap'
    $null = Invoke-SetupProgram $tool ($base + @('--hub-enroll-owner', $hub['name'], '--nickname', $hub['nickname'],
        '--cid', $hub['cid'], '--adc-key-file', "$state/adc.key", '--password-file', $hub['password_file'],
        '--adc-password-file', $hub['adc_password_file'])) 'Hub Owner ADCS enrollment'
}

function Publish-WindowsSetup($Setup, [string]$Destination) {
    $hubSid = Get-RoleSid 'dc24h'
    if (!$hubSid) { throw 'Missing Windows hub service identity' }
    foreach ($file in Get-ChildItem -LiteralPath $Setup.HubState -File) {
        $target = Join-Path $Destination $file.Name
        $Setup.Published.Add($target)
        Copy-Bytes $file.FullName $target
        Set-RoleFileAcl $target @($hubSid)
    }
}

function Undo-WindowsSetup($Setup) {
    foreach ($file in $Setup.Published) { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue }
    if ($Setup.CreatedDatabase) {
        $identifier = Get-SetupSchemaIdentifier $Setup
        $null = Invoke-SetupSql $Setup "DROP DATABASE $identifier;" 'MariaDB schema rollback'
    }
    foreach ($user in $Setup.CreatedUsers) {
        $null = Invoke-SetupSql $Setup "DROP USER '$user'@'127.0.0.1';" 'MariaDB service identity rollback'
    }
}

Export-ModuleMember -Function Read-WindowsSetup, New-WindowsSetupState, Initialize-WindowsSetup, Publish-WindowsSetup, Undo-WindowsSetup
