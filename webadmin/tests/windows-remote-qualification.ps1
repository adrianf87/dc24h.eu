#requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$WebAdminSource,
    [Parameter(Mandatory)][string]$FixtureDirectory,
    [Parameter(Mandatory)][string]$OpenSsl,
    [Parameter(Mandatory)][ValidatePattern('^[1-9][0-9]{0,18}$')][string]$ActorId,
    [Parameter(Mandatory)][string]$AccountPasswordFile,
    [string]$Stage4AdministratorPasswordFile,
    [string]$Stage4AuthorityPasswordFile
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$PSNativeCommandArgumentPassing = 'Standard'
Set-StrictMode -Version Latest

if (!$IsWindows -or $env:DC24H_DISPOSABLE_WINDOWS_FIXTURE -cne '1') { throw 'Use an explicitly disposable Windows qualification guest' }
$FixtureDirectory = [IO.Path]::GetFullPath($FixtureDirectory)
if (Test-Path -LiteralPath $FixtureDirectory) { throw 'Pass an unused fixture path' }
$program = Join-Path $env:ProgramFiles 'dc24h'
$tools = Join-Path $program 'webadmin'
$node = Join-Path $env:ProgramFiles 'nodejs\node.exe'
$state = Join-Path $env:ProgramData 'dc24h-remote'
Import-Module -Name (Join-Path $program 'maintenance\maintenance.psm1') -Scope Local
Assert-LocalPath $AccountPasswordFile
Assert-PrivateEntry (Get-PlainPath $AccountPasswordFile) @('S-1-5-18', 'S-1-5-32-544', [Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
if ((Get-PlainPath $AccountPasswordFile).Length -notin 15..1026) { throw 'Invalid fixture password file size' }
$password = [IO.File]::ReadAllText($AccountPasswordFile).TrimEnd("`r", "`n")

New-PrivateDirectory $FixtureDirectory
$keyFile = Join-Path $FixtureDirectory 'fixture.key'
$certFile = Join-Path $FixtureDirectory 'fixture.crt'
$certConfiguration = Join-Path $FixtureDirectory 'fixture-openssl.ini'
$request = Join-Path $FixtureDirectory 'runtime-input.json'
@'
[req]
prompt = no
distinguished_name = subject
x509_extensions = extensions
[subject]
CN = localhost
[extensions]
subjectAltName = DNS:localhost
'@ | Set-Content -LiteralPath $certConfiguration -Encoding ascii
& $OpenSsl req -x509 -newkey rsa:2048 -sha256 -nodes -days 1 -config $certConfiguration `
    -keyout $keyFile -out $certFile 2> $null
if ($LASTEXITCODE) { throw 'Generate the isolated localhost fixture certificate' }
$certificate = [IO.File]::ReadAllText($certFile)
@{ tls = @{ certificate = $certificate; key = [IO.File]::ReadAllText($keyFile) }; incidentJournal = $true } |
    ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $request -Encoding utf8NoBOM

if (!(Get-Service dc24h-stage4 -ErrorAction SilentlyContinue)) {
    if (!$Stage4AdministratorPasswordFile -or !$Stage4AuthorityPasswordFile) {
        throw 'A stopped Stage IV installation or both private Stage IV SQL fixture password files are required'
    }
    $gatewayPassword = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
    foreach ($file in $Stage4AdministratorPasswordFile, $Stage4AuthorityPasswordFile) {
        Assert-LocalPath $file
        Assert-PrivateEntry (Get-PlainPath $file) @('S-1-5-18', 'S-1-5-32-544', [Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
    }
    $bootstrap = @{
        database = 'dc24h'; port = 16119
        admin = @{ user = 'root'; password = [IO.File]::ReadAllText($Stage4AdministratorPasswordFile).TrimEnd("`r", "`n") }
        authority = @{ user = 'dc24h_stage4_auth'; password = [IO.File]::ReadAllText($Stage4AuthorityPasswordFile).TrimEnd("`r", "`n") }
        gateway = @{ user = 'dc24h_remote_production'; password = $gatewayPassword }
    }
    $result = $bootstrap | ConvertTo-Json -Depth 4 | & $node "$tools\windows-stage4-database.mjs"
    if ($LASTEXITCODE -or ($result | ConvertFrom-Json).sql_grants -cne 'PASS') { throw 'Stage IV fixture SQL provisioning failed' }
    $bootstrap = $null
    $authorityIni = Join-Path $FixtureDirectory 'authority.ini'
    $gatewayJson = Join-Path $FixtureDirectory 'stage4.json'
    @('[database]', 'enabled = on', 'host = 127.0.0.1', 'port = 16119', 'name = dc24h', 'user = dc24h_stage4_auth') |
        Set-Content -LiteralPath $authorityIni -Encoding utf8NoBOM
    $leaf = [Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($certificate)
    try { $fingerprint = $leaf.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256) -replace '(.{2})(?!$)', '$1:' }
    finally { $leaf.Dispose() }
    @{
        activation = 'SET_AFTER_EXPLICIT_APPROVAL'; environment = 'production'; origin = 'https://fixture.example.invalid'
        host = '127.0.0.1'; port = 16119; database = 'dc24h'; user = 'dc24h_remote_production'; password = $gatewayPassword
        key = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)).ToLowerInvariant()
        mailFrom = 'fixture@example.invalid'
        smtp = @{ host = 'smtp.example.invalid'; port = 587; mode = 'starttls'; user = 'fixture'; password = 'disposable-fixture-mail' }
        tls = @{ certificate = $certificate; key = [IO.File]::ReadAllText($keyFile); proxyCa = $certificate; proxyFingerprint = $fingerprint }
    } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $gatewayJson -Encoding utf8NoBOM
    & "$program\maintenance\install-stage4.ps1" -RuntimeJson $gatewayJson -MaintenanceIni $authorityIni `
        -DatabasePasswordFile $Stage4AuthorityPasswordFile
    $gatewayPassword = $null
}
& "$program\maintenance\install-remote.ps1" -RuntimeJson $request

function Invoke-RemoteTool {
    $script = Join-Path $tools $args[0]
    $arguments = if ($args.Count -gt 1) { $args[1..($args.Count - 1)] } else { @() }
    & $node $script @arguments
    if ($LASTEXITCODE) { throw "Offline Windows Remote WebAdmin tool failed: $($args[0])" }
}

function Wait-RemoteLine([Diagnostics.Process]$Process, [string]$Expected) {
    $line = $Process.StandardOutput.ReadLineAsync()
    if (!$line.Wait([TimeSpan]::FromSeconds(60)) -or $line.Result -cne $Expected) {
        $detail = if ($Process.HasExited) { $Process.StandardError.ReadToEnd().Trim() } else { '' }
        if ($detail -cnotmatch '^Windows Remote WebAdmin browser fixture failed during [a-z-]+$') { $detail = '' }
        throw "Windows Remote browser verification failed ($detail)"
    }
}

$seed = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP'
@{ schema = 1; accounts = @{ $ActorId = $seed } } | ConvertTo-Json -Depth 4 |
    Set-Content -LiteralPath "$state\mfa.json" -Encoding utf8NoBOM
Invoke-RemoteTool remote-private-init.mjs --directory $state --rp-id localhost --offline-ack --first-install-ack
Invoke-RemoteTool remote-incident-journal.mjs --initialize "$state\incidents.json" --offline-ack
$runtime = Read-Metadata "$state\remote-runtime.json"
$runtime['activation'] = 'OWNER_REMOTE_WEBADMIN_ACTIVATION_GO'
[IO.File]::WriteAllText("$state\remote-runtime.json", ($runtime | ConvertTo-Json -Depth 4))

$browser = $null
$eventsSince = Get-Date
$started = [Collections.Generic.List[string]]::new()
try {
    foreach ($name in 'dc24h', 'dc24h-stage4', 'dc24h-remote') {
        $started.Add($name)
        Start-Service $name
        (Get-Service $name).WaitForStatus('Running', [TimeSpan]::FromSeconds(65))
    }
    $info = [Diagnostics.ProcessStartInfo]::new($node)
    $info.UseShellExecute = $false
    $info.RedirectStandardInput = $true
    $info.StandardInputEncoding = [Text.UTF8Encoding]::new($false)
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.WorkingDirectory = $WebAdminSource
    foreach ($argument in '--import', 'tsx', 'tests/windows-remote-browser.ts') { $info.ArgumentList.Add($argument) }
    $browser = [Diagnostics.Process]::Start($info)
    $browser.StandardInput.AutoFlush = $true
    $browser.StandardInput.WriteLine((@{ actor = $ActorId; password = $password; seed = $seed;
        certificate = $certificate; restart = $true } | ConvertTo-Json -Compress))
    Wait-RemoteLine $browser 'ready-for-restart'
    Restart-Service dc24h-remote
    (Get-Service dc24h-remote).WaitForStatus('Running', [TimeSpan]::FromSeconds(65))
    $browser.StandardInput.WriteLine('go')
    $browser.StandardInput.Close()
    Wait-RemoteLine $browser 'Windows Remote WebAdmin TOTP and WebAuthn passed'
    if (!$browser.WaitForExit(15000) -or $browser.ExitCode) { throw 'Windows Remote browser fixture failed to exit cleanly' }
} finally {
    if ($browser) {
        if (!$browser.HasExited) { $browser.Kill($true); $null = $browser.WaitForExit(5000) }
        $browser.Dispose()
    }
    for ($index = $started.Count - 1; $index -ge 0; --$index) {
        Stop-Service $started[$index]
        (Get-Service $started[$index]).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15))
    }
    $password = $null
}

Invoke-RemoteTool remote-mfa-tool.mjs --replay "$state\replay.jsonl" --compact-replay --offline-ack
Invoke-RemoteTool remote-audit-archive.mjs --source "$state\audit.jsonl" `
    --archive "$FixtureDirectory\audit-copy.jsonl" --owner-stopped-writer-ack
if ((Get-FileHash -LiteralPath "$state\audit.jsonl").Hash -cne (Get-FileHash -LiteralPath "$FixtureDirectory\audit-copy.jsonl").Hash) {
    throw 'Windows Remote audit archive differs from the verified source'
}
$events = Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'dc24h-remote'; StartTime = $eventsSince }
$mirrored = @($events | ForEach-Object { $_.Properties } | ForEach-Object { $_.Value })
if (!($mirrored -cmatch '^\{"schema":1,"component":"remote-gateway","event":"mfa_ok",')) {
    throw 'Windows Remote WebAdmin did not mirror the fixed TOTP audit event'
}
Write-Output 'Windows Remote WebAdmin SCM, TOTP, WebAuthn restart, Event Log and archive qualification passed'
