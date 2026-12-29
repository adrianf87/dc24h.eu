#requires -Version 7.4
[CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Deploy')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Deploy')][string]$CertificatePem,
    [Parameter(Mandatory, ParameterSetName = 'Deploy')][string]$PrivateKeyPem,
    [Parameter(Mandatory, ParameterSetName = 'Recover')][switch]$Recover
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Import-Module -Name (Join-Path $PSScriptRoot 'maintenance.psm1') -Scope Local
Import-Module -Name (Join-Path $PSScriptRoot 'public-proxy-tls.psm1') -Scope Local

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (!$IsWindows -or ![Environment]::Is64BitProcess -or
    ![Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this command in elevated Windows x64 PowerShell'
}
if (!$PSCmdlet.ShouldProcess('dc24h public HTTPS', $PSCmdlet.ParameterSetName)) { return }

$lock = [Threading.Mutex]::new($false, 'Global\dc24h-install-v1')
$owned = $false
try {
    try { $owned = $lock.WaitOne(0) } catch [Threading.AbandonedMutexException] { $owned = $true }
    if (!$owned) { throw 'Another dc24h installer or maintenance process is running' }
    $gatewayFolder = Join-Path $env:ProgramData 'dc24h-stage4-webadmin'
    $gatewayFile = Join-Path $gatewayFolder 'stage4-runtime.json'
    $gatewaySid = Get-GatewaySid
    if (!$gatewaySid) { throw 'Expected an installed Stage IV gateway' }
    $trusted = @('S-1-5-18', 'S-1-5-32-544', $identity.User.Value, $gatewaySid)
    Assert-LocalPath $gatewayFile
    Assert-PrivateEntry (Get-PlainPath $gatewayFolder) $trusted
    Assert-PrivateEntry (Get-PlainPath $gatewayFile) $trusted
    $runtime = Read-Metadata $gatewayFile
    $profile = Get-ManagedPublicProxy $runtime['origin'] -Recover:$Recover
    if (!$profile) { throw 'Provision the managed Apache public proxy first' }
    if ($Recover) {
        Restore-ManagedPublicProxy $profile
        Write-Output 'Restored the previous public HTTPS certificate'
    } else {
        Install-ManagedPublicProxyCertificate $profile $CertificatePem $PrivateKeyPem
        Write-Output 'Installed and verified the renewed public HTTPS certificate'
    }
} finally {
    if ($owned) { $lock.ReleaseMutex() }
    $lock.Dispose()
}
