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

if (!$IsWindows -or ![Environment]::Is64BitProcess -or
    !([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator))) {
    throw 'Run this command in elevated Windows x64 PowerShell'
}
if (!$PSCmdlet.ShouldProcess('dc24h ADCS', $PSCmdlet.ParameterSetName)) { return }

$program = Join-Path $env:ProgramFiles 'dc24h'
$state = Join-Path $env:ProgramData 'dc24h'
$pending = Join-Path $state '.tls-deploy-pending'
$hub = Join-Path $program 'bin/dc24h.exe'
$operatorSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$adminSids = 'S-1-5-18', 'S-1-5-32-544', $operatorSid
$serviceSid = [Security.Principal.NTAccount]::new('NT SERVICE\dc24h').Translate([Security.Principal.SecurityIdentifier]).Value
$stateSids = $adminSids + $serviceSid
$traversalSids = @((Get-GatewaySid), (Get-RoleSid 'dc24h-stage4'), (Get-RoleSid 'dc24h-remote')) | Where-Object { $_ }

function Get-ManagedFile($Relative, [switch]$AllowMissing) {
    $file = Get-StateFile $state $Relative -AllowMissing:$AllowMissing
    $first = if ($AllowMissing -and !(Test-Path -LiteralPath $file)) { [IO.Path]::GetDirectoryName($file) } else { $file }
    Assert-LocalPath $first
    for ($entry = $first; $entry -ne $state; $entry = [IO.Path]::GetDirectoryName($entry)) {
        Assert-PrivateEntry (Get-PlainPath $entry) $stateSids
    }
    return $file
}

function Get-CertificateIdentities($Cert) {
    $san = $Cert.Extensions['2.5.29.17']
    if (!$san) { throw 'ADCS renewal requires a certificate with subject alternative names' }
    $names = [Security.Cryptography.X509Certificates.X509SubjectAlternativeNameExtension]::new($san.RawData, $san.Critical)
    $identities = @($names.EnumerateDnsNames() | ForEach-Object { 'DNS:' + $_.ToLowerInvariant() }) +
        @($names.EnumerateIPAddresses() | ForEach-Object { 'IP:' + $_.ToString() })
    if (!$identities.Count) { throw 'ADCS renewal requires a DNS or IP subject alternative name' }
    return $identities | Sort-Object -Unique -CaseSensitive
}

function Assert-RenewedCertificate([string]$Previous, [string]$PreviousKey, [string]$Certificate, [string]$Key) {
    $previousLeaf = [Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPemFile($Previous, $PreviousKey)
    try {
        $leaf = [Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPemFile($Certificate, $Key)
        try {
            $now = [DateTime]::UtcNow
            if ($leaf.NotBefore.ToUniversalTime() -gt $now -or $leaf.NotAfter.ToUniversalTime() -le $now) {
                throw 'Renewed ADCS certificate is outside its validity interval'
            }
            $previousIdentities = @(Get-CertificateIdentities $previousLeaf)
            $newIdentities = @(Get-CertificateIdentities $leaf)
            if (Compare-Object $previousIdentities $newIdentities -CaseSensitive) {
                throw 'The renewed certificate changes ADCS DNS or IP identities'
            }
        } finally { $leaf.Dispose() }
    } finally { $previousLeaf.Dispose() }
}

function Invoke-HubReload {
    $result = & $hub --reload-tls $token
    if ($LASTEXITCODE -or ($result | ConvertFrom-Json).status -cne 'reloaded') { throw 'The hub refused the ADCS reload' }
}

function Publish-ManagedFile([string]$Source, [string]$Destination, [string]$AccessSddl) {
    $publication = Join-Path $pending ('publish-' + [guid]::NewGuid().ToString('N'))
    Copy-Bytes $Source $publication
    Set-PublicationAcl $publication $AccessSddl
    Assert-PrivateEntry (Get-PlainPath $publication) $stateSids
    [IO.File]::Move($publication, $Destination, $true)
}

function Complete-Deployment {
    $finished = Join-Path $state ('.tls-finished-' + [guid]::NewGuid().ToString('N'))
    [IO.Directory]::Move($pending, $finished)
    Remove-Item -LiteralPath $finished -Recurse -Force -ErrorAction Continue
}

function Restore-CertificatePair {
    Assert-PrivateEntry (Get-PlainPath $pending) $adminSids
    foreach ($name in 'deployment.json', 'previous-certificate.pem', 'previous-key.pem') {
        Assert-PrivateEntry (Get-PlainPath (Join-Path $pending $name)) $adminSids
    }
    $manifest = Read-Metadata (Join-Path $pending 'deployment.json')
    $previousCertificate = Join-Path $pending 'previous-certificate.pem'
    $previousKey = Join-Path $pending 'previous-key.pem'
    if ($manifest['schema'] -ne 1 -or $manifest['certificate_path'] -ne $certificate -or $manifest['key_path'] -ne $key -or
        $manifest['certificate_sha256'] -cne (Get-Hash $previousCertificate) -or
        $manifest['key_sha256'] -cne (Get-Hash $previousKey)) { throw 'The saved ADCS deployment state is invalid' }
    Publish-ManagedFile $previousCertificate $certificate $manifest['certificate_access']
    Publish-ManagedFile $previousKey $key $manifest['key_access']
    $serviceState = (Get-Service -Name dc24h).Status
    if ($serviceState -eq 'Running') { Invoke-HubReload }
    elseif ($serviceState -ne 'Stopped') { throw 'Wait for the dc24h service transition before retrying recovery' }
    Complete-Deployment
}

$lock = [Threading.Mutex]::new($false, 'Global\dc24h-install-v1')
$owned = $false
$stage = $null
try {
    try { $owned = $lock.WaitOne(0) } catch [Threading.AbandonedMutexException] { $owned = $true }
    if (!$owned) { throw 'Another dc24h installer or maintenance process is running' }
    Assert-LocalPath $state
    Assert-PrivateEntry (Get-PlainPath $state) $stateSids -GatewayTraversalSid $traversalSids
    $service = Get-CimInstance Win32_Service -Filter "Name='dc24h'"
    $expectedCommand = '"{0}\bin\dc24h.exe" --service --config "{1}\dc24h.json"' -f $program, $state
    if ($null -eq $service -or $service.StartName -ne 'NT SERVICE\dc24h' -or $service.PathName -ne $expectedCommand) {
        throw 'Expected a managed dc24h Windows service'
    }
    $settings = Read-Metadata (Get-ManagedFile 'dc24h.json')
    if (!$settings['adcs_port'] -and !$settings['protocol_file']) { throw 'Configure an ADCS listener before deploying certificate renewals' }
    $certificate = Get-ManagedFile $settings['certificate'] -AllowMissing:$Recover
    $key = Get-ManagedFile $settings['private_key'] -AllowMissing:$Recover
    $token = Get-ManagedFile $settings['api_token_file']
    if (@($certificate, $key, $token | Sort-Object -Unique).Count -ne 3) { throw 'TLS and token files must be distinct' }

    if ($Recover) {
        if (!(Test-Path -LiteralPath $pending)) { throw 'There is no interrupted ADCS deployment to recover' }
        Restore-CertificatePair
        Write-Output 'Restored the previous ADCS certificate'
        return
    }
    if ($service.State -ne 'Running') { throw 'Start the dc24h service before deploying the renewed certificate' }
    if (Test-Path -LiteralPath $pending) { throw 'An interrupted ADCS deployment requires -Recover' }
    foreach ($file in $CertificatePem, $PrivateKeyPem) {
        Assert-LocalPath $file
        $entry = Get-PlainPath $file
        Assert-PrivateEntry $entry $stateSids
        if ($entry.PSIsContainer -or $entry.Length -lt 1 -or $entry.Length -gt 1048576) { throw 'Invalid renewed PEM input' }
    }

    $stage = Join-Path $state ('.tls-stage-' + [guid]::NewGuid().ToString('N'))
    New-PrivateDirectory $stage
    Copy-Bytes $certificate (Join-Path $stage 'previous-certificate.pem')
    Copy-Bytes $key (Join-Path $stage 'previous-key.pem')
    Copy-Bytes $CertificatePem (Join-Path $stage 'next-certificate.pem')
    Copy-Bytes $PrivateKeyPem (Join-Path $stage 'next-key.pem')
    Assert-RenewedCertificate (Join-Path $stage 'previous-certificate.pem') (Join-Path $stage 'previous-key.pem') `
        (Join-Path $stage 'next-certificate.pem') (Join-Path $stage 'next-key.pem')
    $access = [Security.AccessControl.AccessControlSections]::Access
    $certificateAccess = (Get-Acl -LiteralPath $certificate).GetSecurityDescriptorSddlForm($access)
    $keyAccess = (Get-Acl -LiteralPath $key).GetSecurityDescriptorSddlForm($access)
    [ordered]@{ schema = 1; certificate_path = $certificate; key_path = $key;
        certificate_access = $certificateAccess; key_access = $keyAccess;
        certificate_sha256 = Get-Hash (Join-Path $stage 'previous-certificate.pem');
        key_sha256 = Get-Hash (Join-Path $stage 'previous-key.pem') } | ConvertTo-Json |
        Set-Content -Encoding utf8NoBOM -LiteralPath (Join-Path $stage 'deployment.json')
    [IO.Directory]::Move($stage, $pending)
    try {
        Publish-ManagedFile (Join-Path $pending 'next-certificate.pem') $certificate $certificateAccess
        Publish-ManagedFile (Join-Path $pending 'next-key.pem') $key $keyAccess
        Invoke-HubReload
    } catch {
        $failure = $_
        try { Restore-CertificatePair }
        catch { throw "ADCS deployment failed ($($failure.Exception.Message)). Recovery failed ($($_.Exception.Message)). Retained the previous pair in $pending." }
        throw "ADCS deployment failed ($($failure.Exception.Message)). The previous certificate was restored."
    }
    Complete-Deployment
    # Keep a bounded record of successful authenticated ADCS reloads.
    $receipt = Join-Path $state 'tls-reload.json'
    $receiptStaging = Join-Path $state ('.tls-receipt-' + [guid]::NewGuid().ToString('N') + '.json')
    try {
        [ordered]@{ schema = 1; certificate_sha256 = Get-Hash $certificate
            reloaded_at = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() } | ConvertTo-Json -Compress |
            Set-Content -Encoding utf8NoBOM -LiteralPath $receiptStaging
        Set-RoleFileAcl $receiptStaging
        if (Test-Path -LiteralPath $receipt) {
            $null = Get-ManagedFile 'tls-reload.json'
            [IO.File]::Replace($receiptStaging, $receipt, [NullString]::Value, $false)
        } else { [IO.File]::Move($receiptStaging, $receipt) }
    } finally {
        if (Test-Path -LiteralPath $receiptStaging) { Remove-Item -LiteralPath $receiptStaging -Force }
    }
    Write-Output 'Installed and reloaded the renewed ADCS certificate'
} finally {
    if ($stage -and (Test-Path -LiteralPath $stage)) { Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction Continue }
    if ($owned) { $lock.ReleaseMutex() }
    $lock.Dispose()
}
