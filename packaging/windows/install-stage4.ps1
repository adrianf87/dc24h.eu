#requires -Version 7.4
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$RuntimeJson,
    [Parameter(Mandatory)][string]$MaintenanceIni,
    [Parameter(Mandatory)][string]$DatabasePasswordFile,
    [switch]$EnableHubMonitoring,
    [switch]$EnableHubControl,
    [switch]$EnableMaintenance
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandArgumentPassing = 'Standard'
Set-StrictMode -Version Latest
Import-Module -Name (Join-Path $PSScriptRoot 'maintenance.psm1') -Scope Local

if (!$IsWindows -or ![Environment]::Is64BitProcess -or
    !([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator))) { throw 'Run this command in elevated Windows x64 PowerShell' }
if (!$PSCmdlet.ShouldProcess('Windows Stage IV', 'Provision stopped manual services')) { return }
$monitorHub = $EnableHubMonitoring -or $EnableHubControl

$program = Join-Path $env:ProgramFiles 'dc24h'
$hubState = Join-Path $env:ProgramData 'dc24h'
$authorityState = Join-Path $env:ProgramData 'dc24h-stage4'
$gatewayState = Join-Path $env:ProgramData 'dc24h-stage4-webadmin'
$sharedState = Join-Path $env:ProgramData 'dc24h-stage4-shared'
$authorityExe = [IO.Path]::Combine($program, 'bin', 'dc24h-account-admin.exe')
$gatewayExe = [IO.Path]::Combine($program, 'bin', 'dc24h-webadmin-service.exe')
$maintenanceExe = [IO.Path]::Combine($program, 'bin', 'dc24h-maintenance.exe')
$node = [IO.Path]::Combine($env:ProgramFiles, 'nodejs', 'node.exe')
$accountToken = Join-Path $sharedState 'account.token'
$gatewayToken = Join-Path $hubState 'gateway.token'
$liveToken = Join-Path $hubState 'live.token'
$maintenanceToken = Join-Path $sharedState 'maintenance.token'
$maintenanceAuditToken = Join-Path $sharedState 'maintenance-audit.token'
$adcMaintenanceToken = Join-Path $sharedState 'adc-maintenance.token'
$runtimeFile = Join-Path $gatewayState 'stage4-runtime.json'
$maintenanceFile = Join-Path $authorityState 'maintenance.ini'
$hubConfiguration = Join-Path $hubState 'dc24h.json'
$adminSid = 'S-1-5-32-544'
$systemSid = 'S-1-5-18'
$operatorSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$adminSids = $adminSid, $systemSid, $operatorSid
$hubSid = [Security.Principal.NTAccount]::new('NT SERVICE\dc24h').Translate([Security.Principal.SecurityIdentifier]).Value
$hubSids = $adminSids + $hubSid

function Invoke-Sc {
    & "$env:SystemRoot/System32/sc.exe" @args | Out-Null
    if ($LASTEXITCODE) { throw "Windows Service Control Manager operation failed (exit $LASTEXITCODE)" }
}

foreach ($file in $RuntimeJson, $MaintenanceIni, $DatabasePasswordFile) {
    Assert-LocalPath $file
    Assert-PrivateEntry (Get-PlainPath $file) $adminSids
}
foreach ($file in $authorityExe, $gatewayExe, $node, (Join-Path $program 'webadmin/windows-stage4.mjs')) { Assert-LocalPath $file }
if ($EnableMaintenance) {
    foreach ($file in $maintenanceExe, (Join-Path $PSScriptRoot 'stage4-host-maintenance.ps1'),
        (Join-Path $PSScriptRoot 'stage4-certificate-maintenance.ps1'),
        (Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe')) { Assert-LocalPath $file }
}
if ((Get-PlainPath $MaintenanceIni).Length -gt 65536 -or (Get-PlainPath $DatabasePasswordFile).Length -notin 1..4096) {
    throw 'Invalid Stage IV maintenance file size'
}
$runtime = Read-Metadata $RuntimeJson
$database = Read-MaintenanceDatabase $MaintenanceIni

$lock = [Threading.Mutex]::new($false, 'Global\dc24h-install-v1')
$owned = $false
$services = [Collections.Generic.List[string]]::new()
$directories = [Collections.Generic.List[string]]::new()
$previousHubAcl = $null
$temporary = $null
$previousConfiguration = $null
$configPublished = $false
$hubTokens = [Collections.Generic.List[string]]::new()
try {
    try { $owned = $lock.WaitOne(0) } catch [Threading.AbandonedMutexException] {
        $owned = $true
        throw 'Inspect the existing installation before provisioning Stage IV after interrupted maintenance'
    }
    if (!$owned) { throw 'Another dc24h maintenance process is running' }
    foreach ($name in 'dc24h-stage4', 'dc24h-webadmin') {
        if (Get-Service -Name $name -ErrorAction SilentlyContinue) { throw "Stage IV service already exists: $name" }
    }
    if ($EnableMaintenance -and (Get-Service dc24h-maintenance -ErrorAction SilentlyContinue)) {
        throw 'Stage IV maintenance service already exists'
    }
    foreach ($path in $authorityState, $gatewayState, $sharedState) {
        if (Test-Path -LiteralPath $path) { throw "Stage IV directory already exists: $path" }
    }

    Assert-LocalPath $hubConfiguration
    Assert-PrivateEntry (Get-PlainPath $hubState) $hubSids
    Assert-PrivateEntry (Get-PlainPath $hubConfiguration) $hubSids
    $hub = Read-Metadata $hubConfiguration
    Assert-Stage4Database $hub['database'] $database $runtime
    if ($monitorHub) {
        if ($hub.Contains('gateway_token_file') -or (Test-Path -LiteralPath $gatewayToken)) {
            throw 'The Windows hub already has a gateway token configured'
        }
    }
    if ($EnableHubControl -and (!$hub['protocol_file'] -or $hub.Contains('live_token_file') -or
        (Test-Path -LiteralPath $liveToken))) {
        throw 'Configure protocol_file and use a fresh live hub control token'
    }

    # Register first so Windows can resolve the two virtual service SIDs.
    $gatewayAccount = 'NT SERVICE\dc24h-webadmin'
    $gatewayCommand = '"{0}" --service "{1}" "{2}"' -f $gatewayExe, $node, $runtimeFile
    Invoke-Sc create dc24h-webadmin binPath= $gatewayCommand start= demand obj= $gatewayAccount
    $services.Add('dc24h-webadmin')
    Invoke-Sc sidtype dc24h-webadmin unrestricted
    $gatewaySid = [Security.Principal.NTAccount]::new($gatewayAccount).Translate([Security.Principal.SecurityIdentifier]).Value

    $authorityAccount = 'NT SERVICE\dc24h-stage4'
    $authorityCommand = '"{0}" --config "{1}" --stage4-serving --service --peer-sid {2}' -f $authorityExe, $maintenanceFile, $gatewaySid
    if ($EnableHubControl) { $authorityCommand += ' --live-token "{0}"' -f $liveToken }
    Invoke-Sc create dc24h-stage4 binPath= $authorityCommand start= demand obj= $authorityAccount
    $services.Add('dc24h-stage4')
    Invoke-Sc sidtype dc24h-stage4 unrestricted
    $authoritySid = [Security.Principal.NTAccount]::new($authorityAccount).Translate([Security.Principal.SecurityIdentifier]).Value
    if ($EnableMaintenance) {
        Invoke-Sc create dc24h-maintenance binPath= ('"{0}" --service' -f $maintenanceExe) start= demand obj= LocalSystem
        $services.Add('dc24h-maintenance')
    }

    $directories.Add($authorityState)
    New-PrivateDirectory $authorityState @($authoritySid)
    $directories.Add($gatewayState)
    New-PrivateDirectory $gatewayState @($gatewaySid)
    $directories.Add($sharedState)
    New-PrivateDirectory $sharedState @($authoritySid, $gatewaySid)

    $authorityPassword = Join-Path $authorityState 'database.password'
    Copy-Bytes $DatabasePasswordFile $authorityPassword
    Set-RoleFileAcl $authorityPassword @($authoritySid)
    New-RoleToken $accountToken @($authoritySid, $gatewaySid)
    if ($EnableMaintenance) {
        New-RoleToken $maintenanceToken @($gatewaySid)
        New-RoleToken $maintenanceAuditToken @($authoritySid)
        if ($EnableHubControl) { New-RoleToken $adcMaintenanceToken @($authoritySid) }
    }
    $ini = @('[database]') + @($database.Keys | ForEach-Object { "$_ = $($database[$_])" }) +
        @('', '[api]', 'enabled = on', "token_file = $accountToken")
    $ini | Set-Content -LiteralPath $maintenanceFile -Encoding utf8NoBOM
    Set-RoleFileAcl $maintenanceFile @($authoritySid)

    $runtime['accountTokenFile'] = $accountToken
    $runtime['accountAuthoritySid'] = $authoritySid
    $null = $runtime.Remove('hubTokenFile')
    $null = $runtime.Remove('liveHubControl')
    $null = $runtime.Remove('maintenanceTokenFile')
    if ($monitorHub) { $runtime['hubTokenFile'] = $gatewayToken }
    if ($EnableHubControl) { $runtime['liveHubControl'] = $true }
    if ($EnableMaintenance) { $runtime['maintenanceTokenFile'] = $maintenanceToken }
    $runtimeText = $runtime | ConvertTo-Json -Depth 16
    if ([Text.Encoding]::UTF8.GetByteCount($runtimeText) -gt 65535) { throw 'Stage IV runtime configuration is too large' }
    [IO.File]::WriteAllText($runtimeFile, $runtimeText)
    Set-RoleFileAcl $runtimeFile @($gatewaySid)

    if ($monitorHub) {
        $previousHubAcl = Get-Acl -LiteralPath $hubState
        Grant-RoleTraversal $hubState $gatewaySid
        $hubTokens.Add($gatewayToken)
        New-RoleToken $gatewayToken @($hubSid, $gatewaySid)
        $hub['gateway_token_file'] = 'gateway.token'
        if ($EnableHubControl) {
            Grant-RoleTraversal $hubState $authoritySid
            $hubTokens.Add($liveToken)
            New-RoleToken $liveToken @($hubSid, $authoritySid)
            $hub['live_token_file'] = 'live.token'
        }
        Assert-PrivateEntry (Get-PlainPath $hubState) $hubSids -GatewayTraversalSid @($gatewaySid, $authoritySid)
        $temporary = Join-Path $hubState ('.stage4-' + [guid]::NewGuid().ToString('N') + '.json')
        $previousConfiguration = Join-Path $hubState ('.stage4-previous-' + [guid]::NewGuid().ToString('N') + '.json')
        [IO.File]::WriteAllText($temporary, ($hub | ConvertTo-Json -Depth 12))
        Set-RoleFileAcl $temporary @($hubSid)
        & "$program/bin/dc24h.exe" --config $temporary --check-config | Out-Null
        if ($LASTEXITCODE) { throw 'The hub refused the staged gateway configuration' }
        [IO.File]::Replace($temporary, $hubConfiguration, $previousConfiguration, $false)
        $configPublished = $true
    }
} catch {
    $failure = $_
    try {
        if ($previousConfiguration -and (Test-Path -LiteralPath $previousConfiguration)) {
            if (Test-Path -LiteralPath $hubConfiguration) { [IO.File]::Replace($previousConfiguration, $hubConfiguration, [NullString]::Value, $false) }
            else { [IO.File]::Move($previousConfiguration, $hubConfiguration) }
        }
        foreach ($token in $hubTokens) {
            if (Test-Path -LiteralPath $token) { Remove-Item -LiteralPath $token -Force }
        }
        if ($previousHubAcl) { Set-Acl -LiteralPath $hubState -AclObject $previousHubAcl }
        foreach ($name in $services) { Invoke-Sc delete $name }
        foreach ($path in $directories) {
            if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse -Force }
        }
    } catch { throw "Stage IV provisioning failed ($($failure.Exception.Message)). Cleanup also failed ($($_.Exception.Message))." }
    throw
} finally {
    if ($temporary -and (Test-Path -LiteralPath $temporary)) { Remove-Item -LiteralPath $temporary -Force -ErrorAction Continue }
    if ($configPublished -and (Test-Path -LiteralPath $previousConfiguration)) {
        Remove-Item -LiteralPath $previousConfiguration -Force -ErrorAction Continue
    }
    if ($owned) { $lock.ReleaseMutex() }
    $lock.Dispose()
}
Write-Output ('Provisioned stopped manual services: ' + ($services -join ', '))
