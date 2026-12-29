#requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$WebAdminSource,
    [Parameter(Mandatory)][string]$FixtureDirectory,
    [Parameter(Mandatory)][string]$OpenSsl,
    [Parameter(Mandatory)][ValidatePattern('^[1-9][0-9]{0,18}$')][string]$ActorId,
    [Parameter(Mandatory)][string]$AccountPasswordFile,
    [Parameter(Mandatory)][string]$MaintenanceIni,
    [Parameter(Mandatory)][string]$HubTokenFile,
    [string]$PanelEntry
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$PSNativeCommandArgumentPassing = 'Standard'
Set-StrictMode -Version Latest

if (!$IsWindows -or $env:DC24H_DISPOSABLE_WINDOWS_FIXTURE -cne '1') { throw 'Use an explicitly disposable Windows qualification guest' }
$FixtureDirectory = [IO.Path]::GetFullPath($FixtureDirectory)
$AccountPasswordFile = [IO.Path]::GetFullPath($AccountPasswordFile)
$MaintenanceIni = [IO.Path]::GetFullPath($MaintenanceIni)
$HubTokenFile = [IO.Path]::GetFullPath($HubTokenFile)
if (Test-Path -LiteralPath $FixtureDirectory) { throw 'Pass an unused fixture path' }
$program = Join-Path $env:ProgramFiles 'dc24h'
$tools = Join-Path $program 'webadmin'
if (!$PanelEntry) { $PanelEntry = Join-Path $tools 'windows-local.mjs' }
$PanelEntry = [IO.Path]::GetFullPath($PanelEntry)
$node = Join-Path $env:ProgramFiles 'nodejs\node.exe'
$accounts = [IO.Path]::GetFullPath((Join-Path (Split-Path -Parent $PanelEntry) '..\bin\dc24h-account-admin.exe'))
Import-Module -Name (Join-Path $program 'maintenance\maintenance.psm1') -Scope Local

function Start-LocalFixtureProgram([string]$Executable, [string[]]$Arguments, [hashtable]$Environment = @{}) {
    $info = [Diagnostics.ProcessStartInfo]::new($Executable)
    $info.UseShellExecute = $false
    $info.RedirectStandardInput = $true
    $info.StandardInputEncoding = [Text.UTF8Encoding]::new($false)
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.WorkingDirectory = $WebAdminSource
    foreach ($argument in $Arguments) { $info.ArgumentList.Add($argument) }
    foreach ($name in $Environment.Keys) { $info.Environment[$name] = $Environment[$name] }
    return [Diagnostics.Process]::Start($info)
}

function Wait-LocalFixtureLine([Diagnostics.Process]$Process, [string]$Pattern, [int]$Seconds) {
    $line = $Process.StandardOutput.ReadLineAsync()
    if (!$line.Wait([TimeSpan]::FromSeconds($Seconds)) -or $line.Result -cnotmatch $Pattern) {
        $detail = if ($Process.HasExited) { $Process.StandardError.ReadToEnd().Trim() } else { '' }
        if ($detail -cnotmatch '^Windows Local WebAdmin browser fixture failed during [a-z0-9-]+$') { $detail = '' }
        throw "Windows Local WebAdmin qualification process failed ($detail)"
    }
}

foreach ($file in $AccountPasswordFile, $MaintenanceIni, $HubTokenFile, $PanelEntry, $accounts) { Assert-LocalPath $file }
Assert-LocalPath (Split-Path -Parent $FixtureDirectory)
Assert-PrivateEntry (Get-PlainPath $AccountPasswordFile) @('S-1-5-18', 'S-1-5-32-544', [Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
if ((Get-PlainPath $AccountPasswordFile).Length -notin 15..1026) { throw 'Invalid fixture password file size' }
$maintenance = [IO.File]::ReadAllText($MaintenanceIni)
if ($maintenance -cnotmatch '(?m)^password_file = db\.password\r?$') { throw 'Expected the disposable MariaDB fixture configuration' }
$databasePasswordFile = Join-Path (Split-Path -Parent $MaintenanceIni) 'db.password'
Assert-LocalPath $databasePasswordFile
Assert-PrivateEntry (Get-PlainPath $databasePasswordFile) @('S-1-5-18', 'S-1-5-32-544', [Security.Principal.WindowsIdentity]::GetCurrent().User.Value)

New-PrivateDirectory $FixtureDirectory
$authority = $null
$panel = $null
$browser = $null
$initiallyRunning = (Get-Service dc24h).Status -eq 'Running'
try {
    $authorityIni = Join-Path $FixtureDirectory 'authority.ini'
    $tokenFile = Join-Path $FixtureDirectory 'local.token'
    $keyFile = Join-Path $FixtureDirectory 'local.key'
    $certFile = Join-Path $FixtureDirectory 'local.crt'
    $certConfiguration = Join-Path $FixtureDirectory 'local-openssl.ini'
    $runtimeFile = Join-Path $FixtureDirectory 'local-runtime.json'
    [IO.File]::WriteAllText($authorityIni, $maintenance)
    [IO.File]::Copy($databasePasswordFile, (Join-Path $FixtureDirectory 'db.password'))
    [IO.File]::WriteAllText($tokenFile, [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)).ToLowerInvariant())
    @'
[req]
prompt = no
distinguished_name = subject
x509_extensions = extensions
[subject]
CN = localhost
[extensions]
subjectAltName = DNS:localhost
extendedKeyUsage = serverAuth
'@ | Set-Content -LiteralPath $certConfiguration -Encoding ascii
    & $OpenSsl req -x509 -newkey rsa:2048 -sha256 -nodes -days 1 -config $certConfiguration `
        -keyout $keyFile -out $certFile 2> $null
    if ($LASTEXITCODE) { throw 'Generate the isolated localhost fixture certificate' }
    $certificate = [IO.File]::ReadAllText($certFile)
    @{ tokenFile = $tokenFile; tls = @{ certificate = $certificate; key = [IO.File]::ReadAllText($keyFile) } } |
        ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $runtimeFile -Encoding utf8NoBOM

    if (!$initiallyRunning) { Start-Service dc24h }
    (Get-Service dc24h).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
    $authority = Start-LocalFixtureProgram $accounts @('--config', $authorityIni, '--local-serving',
        '--local-token', $tokenFile, '--enable-local-host', '--stop-on-stdin')
    Wait-LocalFixtureLine $authority '^dc24h-account-admin .* local WebAdmin ready$' 30
    $panel = Start-LocalFixtureProgram $node @($PanelEntry) @{
        DC24H_LOCAL_ADMIN_CONFIG = $runtimeFile; DC24H_API_TOKEN_FILE = $HubTokenFile
    }
    Wait-LocalFixtureLine $panel '^WebAdmin https://localhost:5173/$' 10
    $browser = Start-LocalFixtureProgram $node @('--import', 'tsx', 'tests/windows-local-browser.ts')
    $browser.StandardInput.WriteLine((@{ actor = $ActorId; certificate = $certificate;
        password = [IO.File]::ReadAllText($AccountPasswordFile).TrimEnd("`r", "`n") } | ConvertTo-Json -Compress))
    $browser.StandardInput.Close()
    $passed = 'Windows Local WebAdmin TLS, proof, CSRF, SCM restart and audit passed'
    Wait-LocalFixtureLine $browser "^$passed$" 100
    if (!$browser.WaitForExit(15000) -or $browser.ExitCode) { throw 'Windows Local WebAdmin browser did not exit cleanly' }
    Write-Output $passed
} finally {
    if ($authority) { $authority.StandardInput.Close() }
    foreach ($process in $browser, $panel, $authority) {
        if (!$process) { continue }
        if (!$process.HasExited -and !$process.WaitForExit(2000)) {
            $process.Kill($true)
            $null = $process.WaitForExit(5000)
        }
        $process.Dispose()
    }
    if (!$initiallyRunning) { Stop-Service dc24h }
    Remove-Item -LiteralPath $FixtureDirectory -Recurse -Force
}
