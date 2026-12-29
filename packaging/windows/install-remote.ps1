#requires -Version 7.4
[CmdletBinding(SupportsShouldProcess)]
param([Parameter(Mandatory)][string]$RuntimeJson)
$ErrorActionPreference = 'Stop'
$PSNativeCommandArgumentPassing = 'Standard'
Set-StrictMode -Version Latest
Import-Module -Name (Join-Path $PSScriptRoot 'maintenance.psm1') -Scope Local

if (!$IsWindows -or ![Environment]::Is64BitProcess -or
    !([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator))) { throw 'Run this command in elevated Windows x64 PowerShell' }
if (!$PSCmdlet.ShouldProcess('dc24h-remote', 'Provision a stopped manual service')) { return }

$program = Join-Path $env:ProgramFiles 'dc24h'
$hub = Join-Path $env:ProgramData 'dc24h'
$shared = Join-Path $env:ProgramData 'dc24h-stage4-shared'
$remote = Join-Path $env:ProgramData 'dc24h-remote'
$accountToken = Join-Path $shared 'remote-account.token'
$observerToken = Join-Path $hub 'remote-observer.token'
$config = Join-Path $hub 'dc24h.json'
$runtimePath = Join-Path $remote 'remote-runtime.json'
$node = Join-Path $env:ProgramFiles 'nodejs\node.exe'
$launcher = Join-Path $program 'bin\dc24h-webadmin-service.exe'
$networkRule = 'dc24h-remote-loopback-egress-v1'
$eventSource = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\dc24h-remote'
$administratorSids = 'S-1-5-18', 'S-1-5-32-544', [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$hubSid = Get-RoleSid dc24h
$authoritySid = Get-RoleSid dc24h-stage4
$gatewaySid = Get-GatewaySid
if (!$hubSid -or !$authoritySid -or !$gatewaySid) { throw 'Install the managed hub and Stage IV before provisioning Remote WebAdmin' }

function Invoke-Sc {
    & "$env:SystemRoot\System32\sc.exe" @args | Out-Null
    if ($LASTEXITCODE) { throw "Windows Service Control Manager operation failed (exit $LASTEXITCODE)" }
}

Assert-LocalPath $RuntimeJson
Assert-PrivateEntry (Get-PlainPath $RuntimeJson) $administratorSids
$input = Read-Metadata $RuntimeJson
if ($input['tls'] -isnot [Collections.IDictionary] -or $input['tls']['certificate'] -isnot [string] -or
    $input['tls']['key'] -isnot [string] -or !$input['tls']['certificate'].StartsWith('-----BEGIN CERTIFICATE-----') -or
    $input['tls']['key'] -cnotmatch '^-----BEGIN (?:EC |RSA )?PRIVATE KEY-----' -or
    ($input.Contains('incidentJournal') -and $input['incidentJournal'] -ne $true)) {
    throw 'Prepare a PEM leaf certificate and private key for localhost in the private runtime JSON'
}
foreach ($file in $launcher, $node, (Join-Path $program 'webadmin\windows-remote.mjs'),
    (Join-Path $program 'bin\dc24h-remote-files.node'), $config, $shared) { Assert-LocalPath $file }

$lock = [Threading.Mutex]::new($false, 'Global\dc24h-install-v1')
$owned = $created = $madeState = $changedAuthority = $published = $createdNetworkRule = $createdEventSource = $false
$priorHubAcl = $priorSharedAcl = $previous = $temporary = $authority = $null
$createdTokens = [Collections.Generic.List[string]]::new()
try {
    try { $owned = $lock.WaitOne(0) } catch [Threading.AbandonedMutexException] {
        $owned = $true
        throw 'Inspect the existing installation before provisioning Remote WebAdmin after interrupted maintenance'
    }
    if (!$owned) { throw 'Another dc24h maintenance process is running' }
    foreach ($name in 'dc24h-webadmin', 'dc24h-stage4', 'dc24h') {
        $service = Get-CimInstance Win32_Service -Filter "Name='$name'"
        if (!$service -or $service.State -ne 'Stopped' -or $service.ProcessId -or $service.StartName -ne "NT SERVICE\$name") {
            throw "Stop managed service $name before provisioning Remote WebAdmin"
        }
        if ($name -eq 'dc24h-stage4') { $authority = $service }
    }
    if ((Get-Service dc24h-remote -ErrorAction SilentlyContinue) -or
        (Test-Path -LiteralPath $remote) -or (Test-Path -LiteralPath $accountToken) -or (Test-Path -LiteralPath $observerToken)) {
        throw 'Remote WebAdmin state or service already exists'
    }
    if (Get-NetFirewallRule -PolicyStore PersistentStore -Name $networkRule -ErrorAction SilentlyContinue) {
        throw 'Remote WebAdmin network policy already exists'
    }
    $authorityExe = Join-Path $program 'bin\dc24h-account-admin.exe'
    $maintenance = Join-Path $env:ProgramData 'dc24h-stage4\maintenance.ini'
    $expectedCommand = '"{0}" --config "{1}" --stage4-serving --service --peer-sid {2}' -f $authorityExe, $maintenance, $gatewaySid
    $liveArgument = ' --live-token "{0}"' -f (Join-Path $hub 'live.token')
    if ($authority.PathName -notin $expectedCommand, ($expectedCommand + $liveArgument)) {
        throw 'Unmanaged Stage IV account service'
    }
    $hubReaders = $administratorSids + $hubSid
    Assert-PrivateEntry (Get-PlainPath $hub) $hubReaders -GatewayTraversalSid @($gatewaySid, $authoritySid)
    Assert-PrivateEntry (Get-PlainPath $shared) ($administratorSids + $authoritySid + $gatewaySid)
    Assert-PrivateEntry (Get-PlainPath $config) $hubReaders
    $outer = Read-Metadata $config
    if ($outer.Contains('remote_token_file')) { throw 'The Windows hub already has a Remote WebAdmin observer token' }

    $remoteAccount = 'NT SERVICE\dc24h-remote'
    $command = '"{0}" --remote-service "{1}" "{2}"' -f $launcher, $node, $runtimePath
    Invoke-Sc create dc24h-remote binPath= $command start= demand obj= $remoteAccount
    $created = $true
    Invoke-Sc sidtype dc24h-remote unrestricted
    $remoteSid = Get-RoleSid dc24h-remote
    if (!$remoteSid) { throw 'Cannot resolve the Remote WebAdmin service identity' }
    $localUser = "D:(A;;CC;;;$remoteSid)"
    $nonLoopback = @('0.0.0.0-126.255.255.255', '128.0.0.0-255.255.255.255', '::/128',
        '::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')
    New-NetFirewallRule -PolicyStore PersistentStore -Name $networkRule -DisplayName 'dc24h Remote WebAdmin loopback egress' `
        -Direction Outbound -Action Block -Enabled True -Profile Any -LocalUser $localUser -RemoteAddress $nonLoopback | Out-Null
    $createdNetworkRule = $true
    $effectiveRule = Get-NetFirewallRule -PolicyStore ActiveStore -Name $networkRule
    $effectiveUser = ($effectiveRule | Get-NetFirewallSecurityFilter).LocalUser
    if ($effectiveRule.Action -ne 'Block' -or $effectiveRule.Direction -ne 'Outbound' -or
        $effectiveRule.Enabled -ne 'True' -or $effectiveUser -cne $localUser) {
        throw 'Remote WebAdmin loopback egress policy is unavailable'
    }
    if (!(Test-Path -LiteralPath $eventSource)) {
        New-Item -Path $eventSource | Out-Null
        $createdEventSource = $true
        New-ItemProperty -LiteralPath $eventSource -Name EventMessageFile -PropertyType ExpandString `
            -Value '%SystemRoot%\System32\EventCreate.exe' | Out-Null
        New-ItemProperty -LiteralPath $eventSource -Name TypesSupported -PropertyType DWord -Value 7 | Out-Null
    }

    New-PrivateDirectory $remote @()
    $madeState = $true
    $stateAcl = Get-Acl -LiteralPath $remote
    $stateAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        [Security.Principal.SecurityIdentifier]::new($remoteSid), 'Modify', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    Set-Acl -LiteralPath $remote -AclObject $stateAcl
    Assert-PrivateEntry (Get-PlainPath $remote) ($administratorSids + $remoteSid)

    $priorHubAcl = Get-Acl -LiteralPath $hub
    $priorSharedAcl = Get-Acl -LiteralPath $shared
    Grant-RoleTraversal $hub $remoteSid
    Grant-RoleTraversal $shared $remoteSid
    $createdTokens.Add($accountToken)
    New-RoleToken $accountToken @($authoritySid, $remoteSid)
    $createdTokens.Add($observerToken)
    New-RoleToken $observerToken @($hubSid, $remoteSid)
    $credentials = [ordered]@{
        activation = 'SET_AFTER_EXPLICIT_APPROVAL'
        accountTokenFile = $accountToken
        accountAuthoritySid = $authoritySid
        hubTokenFile = $observerToken
        limiterKey = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)).ToLowerInvariant()
        tls = @{ certificate = $input['tls']['certificate']; key = $input['tls']['key'] }
    }
    if ($input['incidentJournal'] -eq $true) { $credentials.incidentJournal = $true }
    $content = $credentials | ConvertTo-Json -Depth 4
    if ([Text.Encoding]::UTF8.GetByteCount($content) -gt 65536) { throw 'Remote WebAdmin configuration is too large' }
    [IO.File]::WriteAllText($runtimePath, $content)
    Set-RoleFileAcl $runtimePath @($remoteSid)

    $outer['remote_token_file'] = 'remote-observer.token'
    $temporary = Join-Path $hub ('.remote-' + [guid]::NewGuid().ToString('N') + '.json')
    $previous = "$temporary.previous"
    [IO.File]::WriteAllText($temporary, ($outer | ConvertTo-Json -Depth 12))
    Set-RoleFileAcl $temporary @($hubSid)
    & "$program\bin\dc24h.exe" --config $temporary --check-config | Out-Null
    if ($LASTEXITCODE) { throw 'The hub refused the staged observer configuration' }
    [IO.File]::Replace($temporary, $config, $previous, $false)
    $published = $true
    Invoke-Sc config dc24h-stage4 binPath= ($authority.PathName + (' --remote-token "{0}"' -f $accountToken))
    $changedAuthority = $true
} catch {
    $failure = $_
    try {
        if ($changedAuthority) { Invoke-Sc config dc24h-stage4 binPath= $authority.PathName }
        if ($previous -and (Test-Path -LiteralPath $previous)) { [IO.File]::Replace($previous, $config, [NullString]::Value, $false) }
        foreach ($token in $createdTokens) {
            if (Test-Path -LiteralPath $token) { Remove-Item -LiteralPath $token -Force }
        }
        if ($priorHubAcl) { Set-Acl -LiteralPath $hub -AclObject $priorHubAcl }
        if ($priorSharedAcl) { Set-Acl -LiteralPath $shared -AclObject $priorSharedAcl }
        if ($createdNetworkRule) { Remove-NetFirewallRule -PolicyStore PersistentStore -Name $networkRule }
        if ($createdEventSource) { Remove-Item -LiteralPath $eventSource }
        if ($created) { Invoke-Sc delete dc24h-remote }
        if ($madeState) { Remove-Item -LiteralPath $remote -Recurse -Force }
    } catch { throw "Remote provisioning failed ($($failure.Exception.Message)). Cleanup also failed ($($_.Exception.Message))." }
    throw
} finally {
    if ($temporary -and (Test-Path -LiteralPath $temporary)) { Remove-Item -LiteralPath $temporary -Force -ErrorAction Continue }
    if ($published -and (Test-Path -LiteralPath $previous)) { Remove-Item -LiteralPath $previous -Force -ErrorAction Continue }
    if ($owned) { $lock.ReleaseMutex() }
    $lock.Dispose()
}
Write-Output 'Provisioned stopped manual service dc24h-remote.'
