#requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ApacheArchive,
    [Parameter(Mandatory)][string]$Modules,
    [Parameter(Mandatory)][string]$FixtureDirectory,
    [Parameter(Mandatory)][string]$OpenSsl
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandArgumentPassing = 'Standard'
Set-StrictMode -Version Latest

$apache = Join-Path $env:ProgramFiles 'Apache24'
$maintenance = Join-Path $env:ProgramData 'dc24h-maintenance'
$public = Join-Path $env:ProgramData 'dc24h-public-proxy'
$logs = Join-Path $env:ProgramData 'dc24h-public-proxy-logs'
$service = 'dc24h-public-proxy'
$marker = Join-Path $maintenance 'public-proxy.json'
$fixtureBase = [IO.Path]::GetRelativePath('C:\Qualification', [IO.Path]::GetFullPath($FixtureDirectory))
if (!$IsWindows -or $env:DC24H_DISPOSABLE_WINDOWS_FIXTURE -ne '1' -or !$fixtureBase -or $fixtureBase -eq '.' -or
    $fixtureBase.StartsWith('..') -or [IO.Path]::IsPathRooted($fixtureBase) -or
    (Get-Service -Name $service -ErrorAction SilentlyContinue) -or
    (Test-Path -LiteralPath $apache) -or (Test-Path -LiteralPath $public) -or (Test-Path -LiteralPath $logs) -or
    (Test-Path -LiteralPath $marker) -or (Test-Path -LiteralPath $FixtureDirectory)) {
    throw 'Public proxy qualification requires a new disposable Windows profile'
}
Import-Module -Name (Join-Path $Modules 'maintenance.psm1') -Scope Local
Import-Module -Name (Join-Path $Modules 'public-proxy-tls.psm1') -Scope Local
Assert-LocalPath $ApacheArchive
Assert-LocalPath $OpenSsl
$null = New-PrivateDirectory $FixtureDirectory
if (!(Test-Path -LiteralPath $maintenance)) { $null = New-PrivateDirectory $maintenance }
$owner = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
Assert-PrivateEntry (Get-PlainPath $maintenance) @('S-1-5-18', 'S-1-5-32-544', $owner)

$testHost = 'maintenance-apache.example.invalid'
$port = 9443
$origin = "https://${testHost}:$port"
$opensslConfig = Join-Path $FixtureDirectory 'openssl.cnf'
@"
[req]
prompt = no
distinguished_name = subject
x509_extensions = extensions
[subject]
CN = $testHost
[extensions]
basicConstraints = critical,CA:FALSE
subjectAltName = DNS:$testHost
extendedKeyUsage = serverAuth
"@ | Set-Content -LiteralPath $opensslConfig -Encoding ascii
$created = $false
$marked = $false
$sc = Join-Path $env:SystemRoot 'System32/sc.exe'
function Invoke-ScFixture {
    $diagnostic = & $sc @args 2>&1
    if ($LASTEXITCODE) { throw "Cannot configure the disposable Apache SCM service ($LASTEXITCODE). $diagnostic" }
}
function New-TestPem([string]$Name, [int]$Bits) {
    $certificate = Join-Path $FixtureDirectory "$Name.pem"
    $key = Join-Path $FixtureDirectory "$Name.key"
    & $OpenSsl req -x509 -newkey "rsa:$Bits" -sha256 -nodes -days 1 -config $opensslConfig `
        -keyout $key -out $certificate *> $null
    if ($LASTEXITCODE) { throw 'Cannot generate the disposable TLS pair' }
    foreach ($path in $certificate, $key) { Set-RoleFileAcl $path }
    return @{ certificate = $certificate; key = $key }
}
function Get-TestPairAcl($Profile) {
    $rules = foreach ($path in $Profile.certificate, $Profile.key) {
        $acl = Get-Acl -LiteralPath $path
        $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
        $acl.AreAccessRulesProtected
        $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) |
            ForEach-Object { "$($_.IdentityReference.Value) $($_.AccessControlType) $($_.FileSystemRights)" } | Sort-Object
    }
    return ($rules -join '|')
}
try {
    Expand-Archive -LiteralPath $ApacheArchive -DestinationPath $FixtureDirectory
    [IO.Directory]::Move((Join-Path $FixtureDirectory 'Apache24'), $apache)
    $httpd = Join-Path $apache 'bin\httpd.exe'
    $conf = Join-Path $apache 'conf\httpd.conf'
    $rootPath = $apache.Replace('\', '/')
    $tlsPath = $public.Replace('\', '/')
    $logPath = $logs.Replace('\', '/')
    @"
ServerRoot "$rootPath"
Listen 127.0.0.1:$port
LoadModule authz_core_module modules/mod_authz_core.so
LoadModule ssl_module modules/mod_ssl.so
LoadModule socache_shmcb_module modules/mod_socache_shmcb.so
ServerName $testHost
ErrorLog "$logPath/error.log"
PidFile "$logPath/httpd.pid"
DocumentRoot "$rootPath/htdocs"
<Directory "$rootPath/htdocs">
  Require all granted
</Directory>
<VirtualHost 127.0.0.1:$port>
  ServerName $testHost
  SSLEngine on
  SSLProtocol -all +TLSv1.2 +TLSv1.3
  SSLCipherSuite HIGH:!aNULL:!MD5:@SECLEVEL=2
  SSLCertificateFile "$tlsPath/certificate.pem"
  SSLCertificateKeyFile "$tlsPath/key.pem"
</VirtualHost>
"@ | Set-Content -LiteralPath $conf -Encoding utf8NoBOM
    $null = New-PrivateDirectory $public
    $null = New-PrivateDirectory $logs
    $old = New-TestPem baseline 2048
    $new = New-TestPem renewed 2048
    $bad = New-TestPem weak-fixture 1024
    Copy-Bytes $old.certificate (Join-Path $public 'certificate.pem')
    Copy-Bytes $old.key (Join-Path $public 'key.pem')
    & $httpd -k install -n $service -f $conf *> $null
    if ($LASTEXITCODE) { throw 'Cannot install the disposable Apache service' }
    $created = $true
    Invoke-ScFixture config $service obj= "NT SERVICE\$service" start= demand
    Invoke-ScFixture sidtype $service unrestricted
    $sid = Get-RoleSid $service
    if (!$sid) { throw 'No executable Apache service identity' }

    $acl = Get-Acl -LiteralPath $apache
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    foreach ($access in @(@('S-1-5-18', 'FullControl'), @('S-1-5-32-544', 'FullControl'), @($sid, 'ReadAndExecute'))) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($access[0]), $access[1], 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    }
    Set-Acl -LiteralPath $apache -AclObject $acl
    icacls.exe "$apache\*" /reset /T /Q *> $null
    if ($LASTEXITCODE) { throw 'Cannot restrict the Apache fixture tree' }
    icacls.exe $apache /setowner '*S-1-5-32-544' /T /Q *> $null
    if ($LASTEXITCODE) { throw 'Cannot set the Apache fixture administrative owner' }
    $publicAcl = Get-Acl -LiteralPath $public
    $publicAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        [Security.Principal.SecurityIdentifier]::new($sid), 'ReadAndExecute', 'None', 'None', 'Allow'))
    Set-Acl -LiteralPath $public -AclObject $publicAcl
    foreach ($name in 'certificate.pem', 'key.pem') { Set-RoleFileAcl (Join-Path $public $name) @($sid) }
    $logAcl = Get-Acl -LiteralPath $logs
    $logAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        [Security.Principal.SecurityIdentifier]::new($sid), 'Modify', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    Set-Acl -LiteralPath $logs -AclObject $logAcl
    '{"schema":1,"profile":"apache24"}' | Set-Content -LiteralPath $marker -Encoding utf8NoBOM
    Set-RoleFileAcl $marker
    $marked = $true

    & $httpd -n $service -t
    if ($LASTEXITCODE) { throw 'Cannot validate the disposable public vhost' }
    Start-Service -Name $service
    $profile = Get-ManagedPublicProxy $origin
    $expectedAcl = Get-TestPairAcl $profile
    $oldLeaf = [Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem([IO.File]::ReadAllText($old.certificate))
    $newLeaf = [Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem([IO.File]::ReadAllText($new.certificate))
    try {
        if (!(Test-ManagedPublicProxyPeer $profile $oldLeaf 10)) { throw 'Cannot observe the disposable public TLS baseline' }
        $rolledBack = $false
        try { Install-ManagedPublicProxyCertificate $profile $bad.certificate $bad.key }
        catch { $rolledBack = $_.Exception.Message -like '*previous pair was restored*' }
        if (!$rolledBack -or (Get-TestPairAcl $profile) -cne $expectedAcl -or
            (Get-Hash $profile.certificate) -cne (Get-Hash $old.certificate) -or
            (Get-Hash $profile.key) -cne (Get-Hash $old.key) -or !(Test-ManagedPublicProxyPeer $profile $oldLeaf 10) -or
            (Test-Path -LiteralPath (Join-Path $maintenance '.public-tls-pending'))) {
            throw 'The public proxy did not roll back and authenticate its previous certificate'
        }
        Install-ManagedPublicProxyCertificate $profile $new.certificate $new.key
        if ((Get-TestPairAcl $profile) -cne $expectedAcl -or
            !(Test-ManagedPublicProxyPeer $profile $newLeaf 10) -or (Test-ManagedPublicProxyPeer $profile $oldLeaf)) {
            throw 'The public proxy did not present the new SNI certificate'
        }
        # Reproduce an interruption after publishing just one half of a pair.
        $journal = Join-Path $maintenance '.public-tls-pending'
        $null = New-PrivateDirectory $journal
        $previousCertificate = Join-Path $journal 'previous-certificate.pem'
        $previousKey = Join-Path $journal 'previous-key.pem'
        Copy-Bytes $profile.certificate $previousCertificate
        Copy-Bytes $profile.key $previousKey
        $access = [Security.AccessControl.AccessControlSections]::Access
        $certificateAcl = (Get-Acl -LiteralPath $profile.certificate).GetSecurityDescriptorSddlForm($access)
        $keyAcl = (Get-Acl -LiteralPath $profile.key).GetSecurityDescriptorSddlForm($access)
        $expectedCertificate = Get-Hash $previousCertificate
        $expectedKey = Get-Hash $previousKey
        @{ schema = 1; origin = $profile.origin; certificate_access = $certificateAcl; key_access = $keyAcl
            certificate_sha256 = $expectedCertificate; key_sha256 = $expectedKey } |
            ConvertTo-Json -Compress | Set-Content -LiteralPath (Join-Path $journal 'deployment.json') -Encoding utf8NoBOM
        $interrupted = Join-Path $journal 'published-certificate.pem'
        Copy-Bytes $old.certificate $interrupted
        Set-PublicationAcl $interrupted $certificateAcl
        [IO.File]::Move($interrupted, $profile.certificate, $true)
        if ((Get-Hash $profile.certificate) -ceq $expectedCertificate) { throw 'Fixture did not leave an interrupted pair' }
        Restore-ManagedPublicProxy $profile
        if ((Get-Hash $profile.certificate) -cne $expectedCertificate -or (Get-Hash $profile.key) -cne $expectedKey -or
            (Get-TestPairAcl $profile) -cne $expectedAcl -or (Test-Path -LiteralPath $journal) -or
            !(Test-ManagedPublicProxyPeer $profile $newLeaf 10)) { throw 'Interrupted public TLS pair recovery failed' }
        Write-Output 'Native Windows Apache public TLS replacement, rollback, ACL and interrupted recovery passed'
    } finally { $oldLeaf.Dispose(); $newLeaf.Dispose() }
} finally {
    if ($created) {
        Stop-Service -Name $service -ErrorAction SilentlyContinue
        & $sc delete $service *> $null
    }
    if ($marked -and (Test-Path -LiteralPath $marker)) { Remove-Item -LiteralPath $marker -Force }
}
