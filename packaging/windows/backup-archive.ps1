function Assert-OfflineHub {
    if ((Get-Service -Name dc24h).Status -ne 'Stopped') { throw 'Stop the installed dc24h service before creating the backup' }
    $service = Get-CimInstance Win32_Service -Filter "Name='dc24h'"
    $program = Join-Path $env:ProgramFiles 'dc24h'
    $command = '"{0}\bin\dc24h.exe" --service --config "{1}\dc24h.json"' -f $program, $state
    if ($service.StartName -ne 'NT SERVICE\dc24h' -or $service.PathName -ne $command -or $service.ProcessId) {
        throw 'Expected the stopped, managed dc24h Windows service'
    }
    $services = @('dc24h-stage4', 'dc24h-webadmin', 'dc24h-maintenance', 'dc24h-remote')
    if (Test-Path -LiteralPath (Join-Path $env:ProgramData 'dc24h-maintenance\public-proxy.json')) { $services += 'dc24h-public-proxy' }
    foreach ($name in $services) {
        $optional = Get-CimInstance Win32_Service -Filter "Name='$name'"
        if ($optional -and ($optional.State -ne 'Stopped' -or $optional.ProcessId)) {
            throw "Stop $name before creating the backup"
        }
    }
}

function Get-Stage4State($HubDatabase, $HubConfiguration) {
    $sources = [ordered]@{}
    $authority = Get-CimInstance Win32_Service -Filter "Name='dc24h-stage4'"
    $gateway = Get-CimInstance Win32_Service -Filter "Name='dc24h-webadmin'"
    $maintenanceService = Get-CimInstance Win32_Service -Filter "Name='dc24h-maintenance'"
    $remoteService = Get-CimInstance Win32_Service -Filter "Name='dc24h-remote'"
    if (!$authority -and !$gateway -and !$maintenanceService -and !$remoteService -and
        !$HubConfiguration.Contains('live_token_file') -and !$HubConfiguration.Contains('remote_token_file')) { return $sources }
    if (!$authority -or !$gateway -or $authority.StartName -ne 'NT SERVICE\dc24h-stage4' -or
        $gateway.StartName -ne 'NT SERVICE\dc24h-webadmin') { throw 'Expected both managed Stage IV Windows services' }
    $authoritySid = [Security.Principal.NTAccount]::new($authority.StartName).Translate([Security.Principal.SecurityIdentifier]).Value
    $gatewaySid = [Security.Principal.NTAccount]::new($gateway.StartName).Translate([Security.Principal.SecurityIdentifier]).Value
    $remoteSid = if ($remoteService) { Get-RoleSid 'dc24h-remote' }
    $program = Join-Path $env:ProgramFiles 'dc24h'
    $node = Join-Path $env:ProgramFiles 'nodejs\node.exe'
    $shared = Join-Path $env:ProgramData 'dc24h-stage4-shared'
    $authorityCommand = '"{0}\bin\dc24h-account-admin.exe" --config "{1}\dc24h-stage4\maintenance.ini" --stage4-serving --service --peer-sid {2}' -f $program, $env:ProgramData, $gatewaySid
    $gatewayCommand = '"{0}\bin\dc24h-webadmin-service.exe" --service "{1}" "{2}\dc24h-stage4-webadmin\stage4-runtime.json"' -f $program, $node, $env:ProgramData
    $expected = @{
        authority = $vaultSids + $authoritySid
        gateway = $vaultSids + $gatewaySid
        shared = $vaultSids + $authoritySid + $gatewaySid
    }
    foreach ($role in $stage4Entries.Keys) {
        $folder = Join-Path $env:ProgramData $stage4Entries[$role].directory
        Assert-LocalPath $folder
        Assert-PrivateEntry (Get-PlainPath $folder) $expected[$role] -GatewayTraversalSid $(if ($role -ceq 'shared') { $remoteSid })
        foreach ($name in $stage4Entries[$role].files) {
            $file = Get-PlainPath (Join-Path $folder $name)
            Assert-PrivateEntry $file $expected[$role]
            if ($file.PSIsContainer) { throw 'Expected a Stage IV configuration file' }
            $sources["$role/$name"] = $file.FullName
        }
    }
    $maintenance = Read-MaintenanceDatabase $sources['authority/maintenance.ini']
    $runtime = Read-Metadata $sources['gateway/stage4-runtime.json']
    Assert-Stage4Database $HubDatabase $maintenance $runtime
    Assert-RoleToken $sources['shared/account.token'] @($authoritySid, $gatewaySid)
    if ($runtime['accountTokenFile'] -ne $sources['shared/account.token'] -or $runtime['accountAuthoritySid'] -cne $authoritySid) {
        throw 'The Stage IV runtime must use the managed account token'
    }
    if ($HubConfiguration.Contains('live_token_file')) {
        $live = Get-StateFile $state $HubConfiguration['live_token_file']
        if ($live -ne (Join-Path $state 'live.token') -or $runtime['liveHubControl'] -ne $true) {
            throw 'Expected matching native live control settings'
        }
        $authorityCommand += ' --live-token "{0}"' -f $live
    } elseif ($runtime['liveHubControl'] -eq $true) { throw 'The configured live control token is missing' }

    $maintenanceToken = Join-Path $shared 'maintenance.token'
    $maintenanceAuditToken = Join-Path $shared 'maintenance-audit.token'
    $adcMaintenanceToken = Join-Path $shared 'adc-maintenance.token'
    if ($maintenanceService -or $runtime['maintenanceTokenFile'] -or (Test-Path -LiteralPath $maintenanceToken)) {
        $maintenanceCommand = '"{0}\bin\dc24h-maintenance.exe" --service' -f $program
        if (!$maintenanceService -or $maintenanceService.StartName -ne 'LocalSystem' -or
            $maintenanceService.PathName -ne $maintenanceCommand -or $runtime['maintenanceTokenFile'] -ne $maintenanceToken) {
            throw 'Expected the matching managed maintenance service and token'
        }
        Assert-RoleToken $maintenanceToken @($gatewaySid)
        $sources['shared/maintenance.token'] = $maintenanceToken
        Assert-RoleToken $maintenanceAuditToken @($authoritySid)
        $sources['shared/maintenance-audit.token'] = $maintenanceAuditToken
        if ($runtime['liveHubControl'] -eq $true) {
            Assert-RoleToken $adcMaintenanceToken @($authoritySid)
            $sources['shared/adc-maintenance.token'] = $adcMaintenanceToken
        } elseif (Test-Path -LiteralPath $adcMaintenanceToken) { throw 'Unexpected ADC maintenance token' }
        $maintenanceRoot = Join-Path $env:ProgramData 'dc24h-maintenance'
        if (Test-Path -LiteralPath $maintenanceRoot) {
            Assert-LocalPath $maintenanceRoot
            $localFiles = Get-Tree $maintenanceRoot $vaultSids
            foreach ($key in $localFiles.Keys) {
                if (!(Test-MaintenanceBackupFile $key)) { throw 'Unexpected maintenance file or pending configuration publication' }
                $sources["maintenance/$key"] = $localFiles[$key]
            }
            if ($localFiles.ContainsKey('public-proxy.json')) {
                $proxyModule = Join-Path $PSScriptRoot 'public-proxy-tls.psm1'
                Import-Module -Name $proxyModule -Scope Local
                $profile = Get-ManagedPublicProxy $runtime['origin']
                if (!$profile) { throw 'Missing managed public TLS profile' }
                $sources['public-proxy/certificate.pem'] = $profile.certificate
                $sources['public-proxy/key.pem'] = $profile.key
            }
        }
    } elseif ((Test-Path -LiteralPath $adcMaintenanceToken) -or (Test-Path -LiteralPath $maintenanceAuditToken)) {
        throw 'The maintenance credential requires the managed maintenance service'
    }

    $remoteToken = Join-Path $shared 'remote-account.token'
    if ($remoteService -or $HubConfiguration.Contains('remote_token_file') -or (Test-Path -LiteralPath $remoteToken)) {
        $remote = Join-Path $env:ProgramData 'dc24h-remote'
        $runtimePath = Join-Path $remote 'remote-runtime.json'
        $remoteCommand = '"{0}\bin\dc24h-webadmin-service.exe" --remote-service "{1}" "{2}"' -f $program, $node, $runtimePath
        if (!$remoteSid -or $remoteService.StartName -ne 'NT SERVICE\dc24h-remote' -or $remoteService.PathName -ne $remoteCommand -or
            !$HubConfiguration.Contains('remote_token_file')) { throw 'Expected the matching managed Remote WebAdmin service' }
        $observer = Get-StateFile $state $HubConfiguration['remote_token_file']
        if ($observer -ne (Join-Path $state 'remote-observer.token')) { throw 'Expected the matching hub observer token' }
        Assert-LocalPath $remote
        Assert-PrivateEntry (Get-PlainPath $remote) ($vaultSids + $remoteSid)
        $leasePath = Join-Path $remote '.remote.lock'
        if (Test-Path -LiteralPath $leasePath) {
            $item = Get-PlainPath $leasePath
            Assert-PrivateEntry $item ($vaultSids + $remoteSid)
            if ($item.PSIsContainer -or $item.Length) { throw 'Unexpected Remote WebAdmin lease' }
        }
        $script:remoteLease = [IO.File]::Open($leasePath, 'OpenOrCreate', 'ReadWrite', 'None')
        Assert-RoleToken $remoteToken @($authoritySid, $remoteSid)
        $remoteRuntime = Read-Metadata $runtimePath
        if ($remoteRuntime['accountTokenFile'] -ne $remoteToken -or $remoteRuntime['hubTokenFile'] -ne $observer -or
            $remoteRuntime['accountAuthoritySid'] -cne $authoritySid) { throw 'Remote WebAdmin token paths do not match' }
        Assert-RemoteRuntime $remoteRuntime
        $sources['shared/remote-account.token'] = $remoteToken
        $names = @('remote-runtime.json') + $remoteFiles
        if ($remoteRuntime['incidentJournal'] -eq $true) { $names += 'incidents.json' }
        foreach ($name in $names) {
            $entry = Get-PlainPath (Join-Path $remote $name)
            Assert-PrivateEntry $entry ($vaultSids + $remoteSid)
            if ($entry.PSIsContainer) { throw 'Expected an ordinary Remote WebAdmin state file' }
            $sources["remote/$name"] = $entry.FullName
        }
        $authorityCommand += ' --remote-token "{0}"' -f $remoteToken
    }
    if ($authority.PathName -ne $authorityCommand -or $gateway.PathName -ne $gatewayCommand) {
        throw 'Stage IV service commands do not match the saved state'
    }
    return $sources
}

function Assert-Archive([string]$Root) {
    $files = Get-Tree $Root $vaultSids
    $manifest = Read-Metadata (Join-Path $Root 'backup.json')
    if (!$files.Remove('backup.json') -or $manifest['schema'] -ne 1 -or $manifest['platform'] -cne 'windows-x64' -or
        $manifest['files'] -isnot [Collections.IDictionary] -or $manifest.files.Count -ne $files.Count -or
        ($manifest.Contains('stage4') -and $manifest['stage4'] -isnot [bool]) -or
        !$files.ContainsKey('state/dc24h.json') -or !$files.ContainsKey('state/inventory.json')) {
        throw 'Invalid backup inventory'
    }
    $sidecars = @{}
    $hub = Read-Metadata $files['state/dc24h.json']
    if ($manifest['stage4'] -eq $true) {
        foreach ($role in $stage4Entries.Keys) {
            foreach ($name in $stage4Entries[$role].files) {
                $key = "stage4/$role/$name"
                if (!$files.ContainsKey($key)) { throw 'Incomplete Stage IV backup' }
                $sidecars[$key] = $true
            }
        }
        $runtime = Read-Metadata $files['stage4/gateway/stage4-runtime.json']
        if ($runtime['maintenanceTokenFile']) {
            $token = 'stage4/shared/maintenance.token'
            Assert-RecordedRolePath $runtime['maintenanceTokenFile'] 'dc24h-stage4-shared' 'maintenance.token'
            if (!$files.ContainsKey($token)) { throw 'Incomplete maintenance backup' }
            $sidecars[$token] = $true
            $auditToken = 'stage4/shared/maintenance-audit.token'
            if (!$files.ContainsKey($auditToken)) { throw 'Incomplete maintenance audit backup' }
            $sidecars[$auditToken] = $true
            if ($runtime['liveHubControl'] -eq $true) {
                $adcToken = 'stage4/shared/adc-maintenance.token'
                if (!$files.ContainsKey($adcToken)) { throw 'Incomplete ADC maintenance backup' }
                $sidecars[$adcToken] = $true
            }
            foreach ($key in $files.Keys) {
                if ($key.StartsWith('stage4/maintenance/', [StringComparison]::Ordinal) -and
                    (Test-MaintenanceBackupFile $key.Substring('stage4/maintenance/'.Length))) { $sidecars[$key] = $true }
            }
            if ($files.ContainsKey('stage4/maintenance/public-proxy.json')) {
                $proxy = Read-Metadata $files['stage4/maintenance/public-proxy.json']
                if ($proxy.Count -ne 2 -or $proxy['schema'] -ne 1 -or $proxy['profile'] -cne 'apache24') {
                    throw 'Invalid public proxy backup profile'
                }
                foreach ($name in 'certificate.pem', 'key.pem') {
                    $key = "stage4/public-proxy/$name"
                    if (!$files.ContainsKey($key)) { throw 'Incomplete managed public TLS backup' }
                    $sidecars[$key] = $true
                }
            }
        }
        if ($hub.Contains('live_token_file') -ne ($runtime['liveHubControl'] -eq $true)) {
            throw 'The archived live control settings do not match'
        }
        if ($hub.Contains('remote_token_file')) {
            $token = 'stage4/shared/remote-account.token'
            $configuration = 'stage4/remote/remote-runtime.json'
            if (!$files.ContainsKey($token) -or !$files.ContainsKey($configuration)) { throw 'Incomplete Remote WebAdmin backup' }
            $sidecars[$token] = $true
            $remoteRuntime = Read-Metadata $files[$configuration]
            Assert-RemoteRuntime $remoteRuntime
            Assert-RecordedRolePath $remoteRuntime['accountTokenFile'] 'dc24h-stage4-shared' 'remote-account.token'
            Assert-RecordedRolePath $remoteRuntime['hubTokenFile'] 'dc24h' 'remote-observer.token'
            if ($remoteRuntime['accountAuthoritySid'] -cne $runtime['accountAuthoritySid']) { throw 'Archived authority identities differ' }
            $names = @('remote-runtime.json') + $remoteFiles
            if ($remoteRuntime['incidentJournal'] -eq $true) { $names += 'incidents.json' }
            foreach ($name in $names) {
                $key = "stage4/remote/$name"
                if (!$files.ContainsKey($key)) { throw 'Incomplete Remote WebAdmin state' }
                $sidecars[$key] = $true
            }
        }
    } elseif ($hub.Contains('live_token_file') -or $hub.Contains('remote_token_file')) {
        throw 'Missing Stage IV files for the archived hub bridge'
    }
    foreach ($key in $files.Keys) {
        if ($key -cne 'database.sql' -and !$key.StartsWith('state/', [StringComparison]::Ordinal) -and !$sidecars.ContainsKey($key)) {
            throw 'Unexpected backup file'
        }
        if (!$manifest.files.Contains($key) -or $manifest.files[$key] -cne (Get-Hash $files[$key])) {
            throw "Missing or modified backup file $key"
        }
    }
    $settings = Get-HubSettings (Join-Path $Root 'state')
    if ($files.ContainsKey('database.sql') -ne [bool]$settings -or [bool]$manifest['database'] -ne [bool]$settings -or
        ($settings -and ($manifest.database.name -cne $settings.name -or !$manifest.database.ledger))) {
        throw 'MariaDB dump and saved configuration do not match'
    }
    if ($manifest['stage4'] -eq $true) {
        $maintenance = Read-MaintenanceDatabase $files['stage4/authority/maintenance.ini']
        Assert-Stage4Database $settings $maintenance $runtime
    }
    return $manifest
}

function Restore-Stage4Files([string]$Archive, [string]$Destination) {
    $sidecars = Join-Path $Destination '.stage4-state'
    if (Test-Path -LiteralPath $sidecars) { throw 'The state archive uses the reserved Stage IV recovery directory' }
    $sidecarFiles = Get-Tree (Join-Path $Archive 'stage4') $vaultSids
    foreach ($key in $sidecarFiles.Keys) { Copy-Bytes $sidecarFiles[$key] (Join-Path $sidecars $key) }
}
