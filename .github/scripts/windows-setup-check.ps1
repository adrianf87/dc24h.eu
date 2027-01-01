#requires -Version 7.4
# Exercise both setup validators before creating the test database or registering a service.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Package,
    [Parameter(Mandatory)][string]$Fixture,
    [Parameter(Mandatory)][string]$MariaDbBin
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$maintenance = Join-Path $Package 'payload/maintenance'
Import-Module -Name "$maintenance/maintenance.psm1" -Scope Local
$inputDirectory = Join-Path $Fixture 'private setup'
New-PrivateDirectory $inputDirectory
$setup = Get-Content -Raw -LiteralPath "$maintenance/setup.example.json" | ConvertFrom-Json
$setup.mariadb_bin = (Resolve-Path -LiteralPath $MariaDbBin).Path
$setup.database.port = 16119
$setup.hub_owner.cid = '2OAQNIXGXYDKKV5VMUWQJMEYEFQ64QPULDCLPTI'
foreach ($name in $setup.database.admin_password_file, $setup.webadmin_owner.password_file,
         $setup.hub_owner.password_file, $setup.hub_owner.adc_password_file) {
    $password = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
    [IO.File]::WriteAllText((Join-Path $inputDirectory $name), $password)
}
[IO.File]::WriteAllText((Join-Path $inputDirectory $setup.webadmin_owner.email_file), 'owner@example.invalid')
$protocol = Join-Path $inputDirectory $setup.protocol_file
Set-Content -LiteralPath $protocol -Encoding utf8NoBOM -Value @('[network]', 'listen=none', 'adcs_listen=127.0.0.1:16118')
Copy-Bytes "$Fixture/server.pem" (Join-Path $inputDirectory $setup.certificate)
Copy-Bytes "$Fixture/server.key" (Join-Path $inputDirectory $setup.private_key)
$runtime = Get-Content -Raw -LiteralPath "$maintenance/stage4-runtime.example.json" | ConvertFrom-Json
$runtime.activation = 'OWNER_WEBADMIN_PUBLIC_ACTIVATION_GO'
$runtime.tls.certificate = Get-Content -Raw -LiteralPath "$Fixture/renewed.pem"
$runtime.tls.key = Get-Content -Raw -LiteralPath "$Fixture/renewed.key"
$runtime.tls.proxyCa = Get-Content -Raw -LiteralPath "$Fixture/server.pem"
$proxy = [Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($runtime.tls.proxyCa)
try {
    $runtime.tls.proxyFingerprint = [BitConverter]::ToString($proxy.GetCertHash('SHA256')).Replace('-', ':')
} finally { $proxy.Dispose() }
$runtime | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $inputDirectory $setup.webadmin_runtime) -Encoding utf8NoBOM
$configuration = Join-Path $inputDirectory 'setup.json'
$setup | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $configuration -Encoding utf8NoBOM
$result = & "$Package/install.ps1" -Configuration $configuration -CheckConfiguration
if ($result -cnotcontains 'Windows setup configuration valid') { throw 'Windows setup validation did not complete' }

Set-Content -LiteralPath $protocol -Value @('[network]', 'adcs_listen=invalid') -Encoding utf8NoBOM
try {
    & "$Package/install.ps1" -Configuration $configuration -CheckConfiguration
    throw 'Windows setup accepted an invalid ADCS listener'
} catch {
    if ($_.Exception.Message -notlike 'Hub configuration validation failed*') { throw }
}
if ((Get-Service dc24h -ErrorAction SilentlyContinue) -or (Test-Path "$env:ProgramData/dc24h") -or
    (Test-Path "$env:ProgramFiles/dc24h") -or (Get-ChildItem -LiteralPath $env:ProgramData -Filter 'dc24h-bootstrap-*')) {
    throw 'Windows setup validation left an installation or temporary secrets on the disposable host'
}
