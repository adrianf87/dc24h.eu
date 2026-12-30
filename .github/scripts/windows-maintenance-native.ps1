#requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Root,
    [Parameter(Mandatory)][string]$MariaDbBin,
    [Parameter(Mandatory)][string]$RuntimeBin
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$program = Join-Path $env:ProgramFiles 'dc24h'
$state = Join-Path $env:ProgramData 'dc24h'
$node = Join-Path $env:ProgramFiles 'nodejs\node.exe'
$scratch = [IO.Path]::GetRelativePath([IO.Path]::GetFullPath($env:RUNNER_TEMP), [IO.Path]::GetFullPath($Root))
if (!$IsWindows -or !$scratch -or $scratch -eq '.' -or $scratch.StartsWith('..') -or [IO.Path]::IsPathRooted($scratch) -or
    (Get-Service dc24h).Status -ne 'Stopped' -or
    (Get-Service dc24h-stage4,dc24h-webadmin,dc24h-maintenance,dc24h-remote -ErrorAction SilentlyContinue)) {
    throw 'Stage IV maintenance qualification requires the stopped, disposable hub fixture'
}
Import-Module -Name (Join-Path $program 'maintenance/maintenance.psm1') -Scope Local
$work = Join-Path $Root 'maintenance-probe'
$null = New-PrivateDirectory $work
$utf8 = [Text.UTF8Encoding]::new($false, $true)
$authorityPasswordFile = Join-Path $Root 'stage4-db.password'
$gatewayPasswordFile = Join-Path $Root 'stage4-gateway.password'
$dbPassword = [IO.File]::ReadAllText((Join-Path $Root 'db.password')).Trim()
$authorityPassword = [IO.File]::ReadAllText($authorityPasswordFile).Trim()
$gatewayPassword = [IO.File]::ReadAllText($gatewayPasswordFile).Trim()
$sessionKey = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)).ToLowerInvariant()

function Invoke-FixtureSql([string]$Sql) {
    $before = $env:MYSQL_PWD
    $env:MYSQL_PWD = $dbPassword
    try {
        $Sql | & "$MariaDbBin/mariadb.exe" --no-defaults --host=127.0.0.1 --port=16119 --user=root --binary-mode --batch --skip-column-names dc24h 2>$null
        if ($LASTEXITCODE) { throw 'Maintenance fixture SQL failed' }
    } finally { $env:MYSQL_PWD = $before }
}

function Get-SessionDigest([string]$Value) {
    return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Convert]::FromHexString($Value))).ToLowerInvariant()
}

$provisioning = @{ database = 'dc24h'; port = 16119; admin = @{ user = 'root'; password = $dbPassword }
    authority = @{ user = 'dc24h_stage4_auth'; password = $authorityPassword }
    gateway = @{ user = 'dc24h_stage4_production'; password = $gatewayPassword } }
$provisioning | ConvertTo-Json -Depth 4 -Compress | & $node "$program/webadmin/windows-stage4-database.mjs" | Out-Null
if ($LASTEXITCODE) { throw 'Cannot prepare dedicated Windows Stage IV fixture accounts' }

$fixtureOrigin = 'https://server-747585786.dc24h.eu:7278'
$proxyPem = Join-Path $work 'proxy.pem'
$proxyKey = Join-Path $work 'proxy.key'
$proxyConfiguration = Join-Path $work 'proxy.cnf'
@'
[req]
prompt = no
distinguished_name = subject
x509_extensions = client
[subject]
CN = stage4-proxy
[client]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth
'@ | Set-Content -LiteralPath $proxyConfiguration -Encoding ascii
& "$RuntimeBin/openssl.exe" req -x509 -newkey rsa:2048 -sha256 -nodes -days 1 -config $proxyConfiguration `
    -keyout $proxyKey -out $proxyPem *> $null
if ($LASTEXITCODE) { throw 'Cannot create disposable Stage IV proxy credentials' }
$proxy = [IO.File]::ReadAllText($proxyPem)
$smtpPem = Join-Path $work 'smtp.pem'
$smtpKey = Join-Path $work 'smtp.key'
$smtpConfiguration = Join-Path $work 'smtp.cnf'
@'
[req]
prompt = no
distinguished_name = subject
x509_extensions = fixture
[subject]
CN = localhost
[fixture]
basicConstraints = critical,CA:TRUE
keyUsage = critical,digitalSignature,keyCertSign
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost
'@ | Set-Content -LiteralPath $smtpConfiguration -Encoding ascii
& "$RuntimeBin/openssl.exe" req -x509 -newkey rsa:2048 -sha256 -nodes -days 1 -config $smtpConfiguration `
    -keyout $smtpKey -out $smtpPem *> $null
if ($LASTEXITCODE) { throw 'Cannot create disposable SMTP TLS credentials' }
Set-RoleFileAcl $smtpKey
$server = [IO.File]::ReadAllText((Join-Path $Root 'server.pem'))
$replacement = Join-Path $Root 'renewed-leaf.pem'
$cert = [Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($proxy)
try { $pin = $cert.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256) -creplace '(.{2})(?=.)', '$1:' }
finally { $cert.Dispose() }
$runtime = @{
    activation = 'OWNER_WEBADMIN_PUBLIC_ACTIVATION_GO'; environment = 'production'; origin = $fixtureOrigin
    host = '127.0.0.1'; port = 16119; database = 'dc24h'; user = 'dc24h_stage4_production'; password = $gatewayPassword
    key = $sessionKey; mailFrom = 'stage4-qualification@example.invalid'
    smtp = @{ host = 'localhost'; port = 1465; mode = 'implicit-tls'; user = 'fixture'; password = $sessionKey }
    tls = @{ certificate = $server; key = [IO.File]::ReadAllText((Join-Path $Root 'server.key')); proxyCa = $proxy; proxyFingerprint = $pin }
}
$preparedRuntime = Join-Path $work 'runtime.json'
[IO.File]::WriteAllText($preparedRuntime, ($runtime | ConvertTo-Json -Depth 8 -Compress), $utf8)
$preparedIni = Join-Path $work 'authority.ini'
@'
[database]
enabled = on
host = 127.0.0.1
port = 16119
name = dc24h
user = dc24h_stage4_auth
'@ | Set-Content -LiteralPath $preparedIni -Encoding utf8NoBOM
foreach ($file in $preparedIni, $preparedRuntime) { Set-RoleFileAcl $file }

$privateMaintenance = Join-Path $env:ProgramData 'dc24h-maintenance'
$null = New-PrivateDirectory $privateMaintenance
$certificates = Join-Path $privateMaintenance 'certificates'
$null = New-PrivateDirectory $certificates
$sourcePairs = @{
    hub = @((Join-Path $Root 'server.pem'), (Join-Path $Root 'server.key'))
    webadmin = @($replacement, (Join-Path $Root 'renewed-leaf.key'))
}
foreach ($target in $sourcePairs.Keys) {
    $folder = Join-Path $certificates $target
    $null = New-PrivateDirectory $folder
    $custom = Join-Path $folder 'custom'
    $null = New-PrivateDirectory $custom
    $certificate, $key = $sourcePairs[$target]
    Copy-Bytes $certificate (Join-Path $custom 'certificate.pem')
    Copy-Bytes $key (Join-Path $custom 'key.pem')
    foreach ($file in 'certificate.pem', 'key.pem') { Set-RoleFileAcl (Join-Path $custom $file) }
}
$acme = Join-Path $certificates 'webadmin\acme'
$null = New-PrivateDirectory $acme
$weak = Join-Path $acme 'weak-qualification'
$mismatch = Join-Path $acme 'mismatched-qualification'
foreach ($folder in $weak, $mismatch) { $null = New-PrivateDirectory $folder }
& "$RuntimeBin/openssl.exe" req -x509 -newkey rsa:1024 -sha256 -nodes -days 1 -config "$Root/leaf.cnf" `
    -keyout (Join-Path $weak 'key.pem') -out (Join-Path $weak 'certificate.pem') *> $null
if ($LASTEXITCODE) { throw 'Cannot create disposable weak TLS test credentials' }
Copy-Bytes (Join-Path $Root 'server.pem') (Join-Path $mismatch 'certificate.pem')
Copy-Bytes (Join-Path $Root 'renewed-leaf.key') (Join-Path $mismatch 'key.pem')
foreach ($folder in $weak, $mismatch) {
    foreach ($file in 'certificate.pem', 'key.pem') { Set-RoleFileAcl (Join-Path $folder $file) }
}

$hubConfig = Join-Path $state 'dc24h.json'
$hub = Read-Metadata $hubConfig
if ($hub['protocol_file'] -cne 'policy/hub.ini' -or $hub['database']['name'] -cne 'dc24h' -or $hub['database']['port'] -ne 16119) {
    throw 'Unexpected hub fixture profile'
}
$hub['database']['account_key_file'] = 'owner.adc-key'
$installedAdcKey = Join-Path $state 'owner.adc-key'
Copy-Bytes (Join-Path $Root 'owner.adc-key') $installedAdcKey
Set-RoleFileAcl $installedAdcKey @((Get-RoleSid 'dc24h'))
[IO.File]::WriteAllText($hubConfig, ($hub | ConvertTo-Json -Depth 8 -Compress), $utf8)
& "$program/maintenance/install-stage4.ps1" -RuntimeJson $preparedRuntime -MaintenanceIni $preparedIni `
    -DatabasePasswordFile $authorityPasswordFile -EnableHubControl -EnableMaintenance -Confirm:$false

$ownerSession = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)).ToLowerInvariant()
$adminSession = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)).ToLowerInvariant()
$ownerDigest = Get-SessionDigest $ownerSession
$adminDigest = Get-SessionDigest $adminSession
$timestamp = [DateTimeOffset]::UtcNow
$now = $timestamp.ToUnixTimeMilliseconds()
$seconds = $timestamp.ToUnixTimeSeconds()
$deadline = $timestamp.AddMinutes(10).ToUnixTimeMilliseconds()
Invoke-FixtureSql @"
INSERT INTO dc24h_accounts (name,role,status,created_at,updated_at) VALUES ('MaintenanceFixtureAdmin','administrator','active',$seconds,$seconds);
INSERT INTO dc24h_emails (account_id,email,verified_at) SELECT id,'maintenance-admin@example.invalid',$now FROM dc24h_accounts WHERE name='MaintenanceFixtureAdmin';
INSERT INTO dc24h_sessions (token,account_id,revision,issued_at,seen_at,expires_at) SELECT UNHEX('$ownerDigest'),id,revision,$now,$now,$deadline FROM dc24h_accounts WHERE name='WinOwner' AND role='owner' AND status='active';
INSERT INTO dc24h_sessions (token,account_id,revision,issued_at,seen_at,expires_at) SELECT UNHEX('$adminDigest'),id,revision,$now,$now,$deadline FROM dc24h_accounts WHERE name='MaintenanceFixtureAdmin' AND role='administrator' AND status='active';
"@
$serviceNames = 'dc24h', 'dc24h-stage4', 'dc24h-maintenance', 'dc24h-webadmin'
$auditBefore = Invoke-FixtureSql 'SELECT COALESCE(MAX(id),0) FROM dc24h_audit_events;'
if ($auditBefore -cnotmatch '^[0-9]+$') { throw 'Cannot determine fixture audit range' }
$smtpCertificate = [IO.File]::ReadAllText($smtpPem)
$smtpTrust = [Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($smtpCertificate)
$rootStore = [Security.Cryptography.X509Certificates.X509Store]::new('Root', 'LocalMachine')
$trustAdded = $false
try {
    # The SCM launcher uses the Windows trust store. Scope the synthetic CA
    # to this disposable run and remove only its newly generated thumbprint.
    $rootStore.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
    if ($rootStore.Certificates.Find('FindByThumbprint', $smtpTrust.Thumbprint, $false).Count) {
        throw 'Unexpected preexisting synthetic SMTP trust'
    }
    $rootStore.Add($smtpTrust)
    $trustAdded = $true
    foreach ($name in $serviceNames) { Start-Service $name }
    $probe = (Resolve-Path -LiteralPath 'webadmin/tests/windows-stage4-maintenance.mjs').Path
    @{ origin = $fixtureOrigin; proxyCert = $proxy; proxyKey = [IO.File]::ReadAllText($proxyKey);
        gatewayCa = $server; ownerSession = $ownerSession; adminSession = $adminSession
        webadminCertificate = $replacement; deployHubCertificate = $true
        gatewayConfig = Join-Path $env:ProgramData 'dc24h-stage4-webadmin\stage4-runtime.json'
        smtp = @{ certificate = $smtpCertificate; key = [IO.File]::ReadAllText($smtpKey); port = 1465
            user = 'fixture'; password = $sessionKey; sender = $runtime.mailFrom; recipient = 'windows-owner@example.invalid'
            account = 'WinOwner'; accountPassword = [IO.File]::ReadAllText((Join-Path $Root 'owner.password')).Trim() } } |
        ConvertTo-Json -Depth 4 -Compress | & $node $probe --disposable-local-vm
    if ($LASTEXITCODE) { throw 'Windows Stage IV maintenance probe failed' }
    $auditResult = Invoke-FixtureSql @"
SELECT CONCAT(
    SUM(e.action='configuration.write' AND e.outcome='succeeded'), ':',
    SUM(e.action='configuration.write' AND e.outcome='failed'), ':',
    SUM(e.action='configuration.restore' AND e.outcome='succeeded'), ':',
    SUM(e.action='hub.restart' AND e.outcome='succeeded'), ':',
    SUM(a.name<>'WinOwner'))
FROM dc24h_audit_events e JOIN dc24h_accounts a ON e.actor_id=a.id WHERE e.id>$auditBefore;
"@
    if ($auditResult -cne '3:3:1:1:0') { throw 'Windows browser maintenance audit did not confirm the Owner and outcomes' }
    '' | & "$RuntimeBin/openssl.exe" s_client -connect 127.0.0.1:16118 -servername localhost `
        -CAfile "$Root/server.pem" -verify_hostname localhost -verify_return_error -brief -no_ign_eof *> $null
    if ($LASTEXITCODE) { throw 'Hub did not present the browser-selected ADCS certificate' }
} finally {
    for ($index = $serviceNames.Count - 1; $index -ge 0; $index--) {
        Stop-Service $serviceNames[$index] -ErrorAction Continue
    }
    try { if ($trustAdded) { $rootStore.Remove($smtpTrust) } }
    finally { $rootStore.Dispose(); $smtpTrust.Dispose() }
    Invoke-FixtureSql "DELETE FROM dc24h_sessions WHERE token IN (UNHEX('$ownerDigest'),UNHEX('$adminDigest'));"
}
if (Get-ChildItem -LiteralPath $privateMaintenance -Directory -Filter 'tls-check-*' -Force) {
    throw 'Gateway TLS validation left a private working directory after shutdown'
}
$backup = Join-Path $program 'maintenance/backup.ps1'
$archive = & $backup -Action Create -Name qualification-maintenance -MariaDbBin $MariaDbBin `
    -SqlUser root -SqlPasswordFile (Join-Path $Root 'db.password')
& $backup -Action Verify -Name qualification-maintenance
foreach ($file in 'stage4/shared/adc-maintenance.token', 'stage4/shared/maintenance.token',
    'stage4/shared/maintenance-audit.token', 'state/live.token',
    'stage4/maintenance/certificates/hub/custom/key.pem', 'stage4/maintenance/configuration.previous.json') {
    if (!(Test-Path -LiteralPath (Join-Path $archive $file) -PathType Leaf)) { throw 'Maintenance backup lost its matched state' }
}
