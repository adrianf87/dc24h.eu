#requires -Version 7.4
Set-StrictMode -Version Latest
Import-Module -Name (Join-Path $PSScriptRoot 'maintenance.psm1') -Scope Local

$apacheService = 'dc24h-public-proxy'
$administrators = @('S-1-5-18', 'S-1-5-32-544', [Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
$maintenanceRoot = Join-Path $env:ProgramData 'dc24h-maintenance'
$proxyState = Join-Path $env:ProgramData 'dc24h-public-proxy'
$publicPending = Join-Path $maintenanceRoot '.public-tls-pending'

function Assert-ExecutableEntry($Entry, [string]$ProxySid) {
    Assert-PrivateEntry $Entry ($administrators + $ProxySid)
    $acl = Get-Acl -LiteralPath $Entry.FullName
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $administrators) {
        throw 'Public proxy executable and configuration require administrative ownership'
    }
    $read = [int]([Security.AccessControl.FileSystemRights]'ReadAndExecute,Synchronize')
    $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
    foreach ($ace in $descriptor.DiscretionaryAcl) {
        if ($ace.AceType -eq 'AccessAllowed' -and $ace.SecurityIdentifier.Value -eq $ProxySid -and
            ($ace.AccessMask -band (-bnot $read))) { throw 'The public proxy can modify its executable or configuration' }
    }
}

function Get-ManagedPublicProxy([string]$Origin, [switch]$Recover) {
    $marker = Join-Path $maintenanceRoot 'public-proxy.json'
    if (!(Test-Path -LiteralPath $marker)) { return $null }
    Assert-LocalPath $marker
    Assert-PrivateEntry (Get-PlainPath $maintenanceRoot) $administrators
    Assert-PrivateEntry (Get-PlainPath $marker) $administrators
    $settings = Read-Metadata $marker
    $uri = [Uri]::new($Origin, [UriKind]::Absolute)
    if ($settings.Count -ne 2 -or $settings['schema'] -ne 1 -or $settings['profile'] -cne 'apache24' -or
        $uri.Scheme -cne 'https' -or $uri.HostNameType -ne 'Dns' -or $uri.UserInfo -or $uri.AbsolutePath -cne '/' -or
        $uri.Query -or $uri.Fragment -or $uri.IdnHost -cnotmatch '^[a-z0-9][a-z0-9.-]{0,252}$' -or $uri.Port -eq 4278) {
        throw 'Invalid protected public proxy settings'
    }
    $service = Get-CimInstance Win32_Service -Filter "Name='$apacheService'"
    $root = Join-Path $env:ProgramFiles 'Apache24'
    $httpd = Join-Path $root 'bin\httpd.exe'
    $standard = '"{0}" -k runservice' -f $httpd
    $named = "$standard -n $apacheService"
    $sid = Get-RoleSid $apacheService
    if (!$sid -or !$service -or $service.StartName -ne "NT SERVICE\$apacheService" -or $service.PathName -notin $standard, $named) {
        throw 'Expected the designated native Apache Windows service'
    }
    $directories = $root, (Join-Path $root 'bin'), (Join-Path $root 'conf'), (Join-Path $root 'modules')
    foreach ($directory in $directories) {
        Assert-LocalPath $directory
        Assert-ExecutableEntry (Get-PlainPath $directory) $sid
    }
    foreach ($directory in $directories[1..3]) {
        foreach ($child in Get-ChildItem -LiteralPath $directory -Recurse -Force) {
            Assert-ExecutableEntry (Get-PlainPath $child.FullName) $sid
        }
    }
    Assert-LocalPath $httpd
    Assert-LocalPath $proxyState
    Assert-ExecutableEntry (Get-PlainPath $proxyState) $sid
    $certificate = Join-Path $proxyState 'certificate.pem'
    $key = Join-Path $proxyState 'key.pem'
    foreach ($path in $certificate, $key) {
        if ($Recover -and !(Test-Path -LiteralPath $path)) { continue }
        $entry = Get-PlainPath $path
        Assert-ExecutableEntry $entry $sid
        if ($entry.PSIsContainer -or $entry.Length -notin 1..1048576) { throw 'Invalid installed public TLS pair' }
    }
    return @{ host = $uri.IdnHost; port = $uri.Port; origin = $uri.GetLeftPart([UriPartial]::Authority)
        executable = $httpd; sid = $sid; certificate = $certificate; key = $key }
}

function Test-ManagedPublicProxyPeer($Profile, $Certificate, [int]$Attempts = 1) {
    if ((Get-Service -Name $apacheService).Status -ne 'Running') { return $false }
    if (!('Dc24hPublicProxyProbe' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Threading;

public static class Dc24hPublicProxyProbe
{
    public static bool Matches(string host, int port, string fingerprint)
    {
        using var limit = new CancellationTokenSource(1500);
        using var client = new TcpClient(AddressFamily.InterNetwork);
        try
        {
            client.ConnectAsync(IPAddress.Loopback, port, limit.Token).AsTask().GetAwaiter().GetResult();
            using var tls = new SslStream(client.GetStream(), false, (_, cert, chain, errors) =>
                cert != null && (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == SslPolicyErrors.None &&
                String.Equals(cert.GetCertHashString(HashAlgorithmName.SHA256), fingerprint, StringComparison.OrdinalIgnoreCase));
            var options = new SslClientAuthenticationOptions { TargetHost = host, AllowTlsResume = false };
            tls.AuthenticateAsClientAsync(options, limit.Token).GetAwaiter().GetResult();
            return tls.IsEncrypted && tls.IsAuthenticated;
        }
        catch (Exception e) when (e is System.IO.IOException || e is SocketException ||
            e is System.Security.Authentication.AuthenticationException || e is OperationCanceledException)
        {
            return false;
        }
    }
}
'@
    }
    $fingerprint = $Certificate.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256)
    for ($remaining = $Attempts; $remaining -gt 0; --$remaining) {
        if ([Dc24hPublicProxyProbe]::Matches($Profile.host, $Profile.port, $fingerprint)) { return $true }
        if ($remaining -gt 1) { Start-Sleep -Milliseconds 250 }
    }
    return $false
}

function Test-PublicSiteConfig($Profile) {
    & $Profile.executable -n $apacheService -t *> $null
    if ($LASTEXITCODE) { throw 'The public proxy refused its TLS configuration' }
}

function Restart-PublicSite($Profile, $Leaf) {
    Test-PublicSiteConfig $Profile
    & $Profile.executable -k restart -n $apacheService *> $null
    if ($LASTEXITCODE -or !(Test-ManagedPublicProxyPeer $Profile $Leaf 10)) { throw 'Could not verify the public TLS certificate' }
}

function Get-PublicCertificateNames($Certificate) {
    $san = $Certificate.Extensions['2.5.29.17']
    if (!$san) { throw 'Expected public certificate subject alternative names' }
    $names = [Security.Cryptography.X509Certificates.X509SubjectAlternativeNameExtension]::new($san.RawData, $san.Critical)
    return @($names.EnumerateDnsNames() | ForEach-Object { 'DNS:' + $_.ToLowerInvariant() }) +
        @($names.EnumerateIPAddresses() | ForEach-Object { 'IP:' + $_.ToString() }) | Sort-Object -Unique -CaseSensitive
}

function Publish-PublicFile($Profile, [string]$Source, [string]$Destination, [string]$Access) {
    $stage = Join-Path $publicPending ('.publish-' + [guid]::NewGuid().ToString('N'))
    Copy-Bytes $Source $stage
    Set-PublicationAcl $stage $Access
    Assert-ExecutableEntry (Get-PlainPath $stage) $Profile.sid
    [IO.File]::Move($stage, $Destination, $true)
}

function Complete-PublicDeployment {
    $finished = Join-Path $maintenanceRoot ('.public-tls-complete-' + [guid]::NewGuid().ToString('N'))
    [IO.Directory]::Move($publicPending, $finished)
    Remove-Item -LiteralPath $finished -Recurse -Force
}

function Restore-ManagedPublicProxy($Profile, [switch]$RestoreRunning) {
    Assert-LocalPath $publicPending
    Assert-PrivateEntry (Get-PlainPath $publicPending) $administrators
    foreach ($name in 'deployment.json', 'previous-certificate.pem', 'previous-key.pem') {
        Assert-PrivateEntry (Get-PlainPath (Join-Path $publicPending $name)) $administrators
    }
    $saved = Read-Metadata (Join-Path $publicPending 'deployment.json')
    $previousCertificate = Join-Path $publicPending 'previous-certificate.pem'
    $previousKey = Join-Path $publicPending 'previous-key.pem'
    if ($saved['schema'] -ne 1 -or $saved['origin'] -cne $Profile.origin -or
        $saved['certificate_sha256'] -cne (Get-Hash $previousCertificate) -or
        $saved['key_sha256'] -cne (Get-Hash $previousKey)) { throw 'Invalid pending public TLS deployment' }
    Publish-PublicFile $Profile $previousCertificate $Profile.certificate $saved['certificate_access']
    Publish-PublicFile $Profile $previousKey $Profile.key $saved['key_access']
    $status = (Get-Service -Name $apacheService).Status
    if ($status -eq 'Stopped' -and $RestoreRunning) {
        Test-PublicSiteConfig $Profile
        Start-Service -Name $apacheService
        $status = (Get-Service -Name $apacheService).Status
    }
    if ($status -eq 'Running') {
        $leaf = [Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPemFile($Profile.certificate, $Profile.key)
        try { Restart-PublicSite $Profile $leaf } finally { $leaf.Dispose() }
    } elseif ($status -ne 'Stopped') { throw 'Wait for the public proxy to settle before recovering its TLS pair' }
    Complete-PublicDeployment
}

function Install-ManagedPublicProxyCertificate($Profile, [string]$Certificate, [string]$Key) {
    if ((Get-Service -Name $apacheService).Status -ne 'Running' -or (Test-Path -LiteralPath $publicPending)) {
        throw 'Expected a running public proxy without pending TLS recovery'
    }
    foreach ($file in $Certificate, $Key) {
        Assert-LocalPath $file
        $entry = Get-PlainPath $file
        Assert-PrivateEntry $entry $administrators
        if ($entry.PSIsContainer -or $entry.Length -notin 1..1048576) { throw 'Invalid staged public TLS input' }
    }
    $stage = Join-Path $maintenanceRoot ('.public-tls-stage-' + [guid]::NewGuid().ToString('N'))
    $null = New-PrivateDirectory $stage
    try {
        $previousCertificate = Join-Path $stage 'previous-certificate.pem'
        $previousKey = Join-Path $stage 'previous-key.pem'
        $nextCertificate = Join-Path $stage 'next-certificate.pem'
        $nextKey = Join-Path $stage 'next-key.pem'
        Copy-Bytes $Profile.certificate $previousCertificate
        Copy-Bytes $Profile.key $previousKey
        Copy-Bytes $Certificate $nextCertificate
        Copy-Bytes $Key $nextKey
        $previous = [Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPemFile($previousCertificate, $previousKey)
        try {
            $next = [Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPemFile($nextCertificate, $nextKey)
            try {
                $now = [DateTime]::UtcNow
                if ($next.NotBefore.ToUniversalTime() -gt $now -or $next.NotAfter.ToUniversalTime() -le $now -or
                    (Compare-Object @(Get-PublicCertificateNames $previous) @(Get-PublicCertificateNames $next) -CaseSensitive) -or
                    !(Test-ManagedPublicProxyPeer $Profile $previous)) { throw 'Public TLS pair or baseline verification failed' }
                $access = [Security.AccessControl.AccessControlSections]::Access
                $certAcl = (Get-Acl -LiteralPath $Profile.certificate).GetSecurityDescriptorSddlForm($access)
                $keyAcl = (Get-Acl -LiteralPath $Profile.key).GetSecurityDescriptorSddlForm($access)
                [ordered]@{ schema = 1; origin = $Profile.origin; certificate_access = $certAcl; key_access = $keyAcl
                    certificate_sha256 = Get-Hash $previousCertificate; key_sha256 = Get-Hash $previousKey } |
                    ConvertTo-Json -Compress | Set-Content -LiteralPath (Join-Path $stage 'deployment.json') -Encoding utf8NoBOM
                [IO.Directory]::Move($stage, $publicPending)
                try {
                    Publish-PublicFile $Profile (Join-Path $publicPending 'next-certificate.pem') $Profile.certificate $certAcl
                    Publish-PublicFile $Profile (Join-Path $publicPending 'next-key.pem') $Profile.key $keyAcl
                    Restart-PublicSite $Profile $next
                } catch {
                    try { Restore-ManagedPublicProxy $Profile -RestoreRunning }
                    catch { throw 'Public TLS deployment and recovery require operator verification' }
                    throw 'Public TLS deployment failed. The previous pair was restored.'
                }
                Complete-PublicDeployment
            } finally { $next.Dispose() }
        } finally { $previous.Dispose() }
    } finally {
        if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
    }
}

Export-ModuleMember -Function Get-ManagedPublicProxy, Test-ManagedPublicProxyPeer, Install-ManagedPublicProxyCertificate, Restore-ManagedPublicProxy
