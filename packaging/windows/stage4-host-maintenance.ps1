#requires -Version 7.4
param([switch]$LocalOperator)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Set-StrictMode -Version Latest
Import-Module -Name (Join-Path $PSScriptRoot 'maintenance.psm1') -Scope Local
Import-Module -Name (Join-Path $PSScriptRoot 'public-proxy-tls.psm1') -Scope Local

$admins = 'S-1-5-18', 'S-1-5-32-544'
$program = Join-Path $env:ProgramFiles 'dc24h'
$hubRoot = Join-Path $env:ProgramData 'dc24h'
$gatewayRoot = Join-Path $env:ProgramData 'dc24h-stage4-webadmin'
$privateRoot = Join-Path $env:ProgramData 'dc24h-maintenance'
$hubConfig = Join-Path $hubRoot 'dc24h.json'
$gatewayConfig = Join-Path $gatewayRoot 'stage4-runtime.json'
$managedHubSids = $admins + [Security.Principal.NTAccount]::new('NT SERVICE\dc24h').Translate([Security.Principal.SecurityIdentifier]).Value
$gatewaySid = Get-GatewaySid
$hubTraversalSids = @($gatewaySid, (Get-RoleSid 'dc24h-stage4'), (Get-RoleSid 'dc24h-remote')) | Where-Object { $_ }
$managedGatewaySids = $admins + $gatewaySid
$utf8 = [Text.UTF8Encoding]::new($false, $true)
$failure = [ordered]@{ status = 503; body = @{ error = 'not_ready_or_unavailable' } }
$lock = $null
$owned = $false

function Deny([int]$Status, [string]$Code) {
    $failure['status'] = $Status
    $failure['body']['error'] = $Code
    throw 'Windows maintenance refused'
}

function Assert-Fields([string[]]$Names = @()) {
    if ($request.Count -ne ($Names.Count + 1)) { Deny 400 'bad_request' }
    foreach ($name in $Names) {
        if (!$request.Contains($name) -or $request[$name] -isnot [string]) { Deny 400 'bad_request' }
    }
}

function Assert-HubService {
    Assert-LocalPath $hubRoot
    Assert-PrivateEntry (Get-PlainPath $hubRoot) $managedHubSids -GatewayTraversalSid $hubTraversalSids
    $service = Get-Service -Name 'dc24h' -ErrorAction SilentlyContinue
    $registration = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\dc24h' -ErrorAction SilentlyContinue
    $command = '"{0}\bin\dc24h.exe" --service --config "{1}"' -f $program, $hubConfig
    if ($null -eq $service -or $null -eq $registration -or
        $registration.ObjectName -ne 'NT SERVICE\dc24h' -or $registration.ImagePath -ne $command) {
        Deny 503 'service_unavailable'
    }
    return $service
}

function Assert-ManagedLeaf([string]$Root, [string]$File, [string[]]$Allowed) {
    Assert-LocalPath $File
    if (!$File.StartsWith("$Root\", [StringComparison]::OrdinalIgnoreCase)) { Deny 503 'not_ready_or_unavailable' }
    for ($entry = $File; $entry -ne $Root; $entry = [IO.Path]::GetDirectoryName($entry)) {
        Assert-PrivateEntry (Get-PlainPath $entry) $Allowed
    }
    return $File
}

function Initialize-PrivateRoot {
    if (!(Test-Path -LiteralPath $privateRoot)) { $null = New-PrivateDirectory $privateRoot }
    Assert-LocalPath $privateRoot
    Assert-PrivateEntry (Get-PlainPath $privateRoot) $admins
}

function Write-Durable([string]$Path, [string]$Content) {
    $file = [IO.File]::Open($Path, 'CreateNew', 'Write', 'None')
    try {
        $bytes = $utf8.GetBytes($Content)
        $file.Write($bytes, 0, $bytes.Length)
        $file.Flush($true)
    } finally { $file.Dispose() }
}

function Publish-Text([string]$Destination, [string]$Content, [switch]$KeepAcl) {
    $temporary = Join-Path $privateRoot ([Guid]::NewGuid().ToString('N') + '.new')
    try {
        Write-Durable $temporary $Content
        if ($KeepAcl) {
            $access = [Security.AccessControl.AccessControlSections]::Access
            Set-PublicationAcl $temporary ((Get-Acl -LiteralPath $Destination).GetSecurityDescriptorSddlForm($access))
        }
        [IO.File]::Move($temporary, $Destination, $true)
    } finally {
        if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Force }
    }
}

. (Join-Path $PSScriptRoot 'stage4-certificate-maintenance.ps1')

function Service-Control([string]$Operation) {
    Assert-Fields
    $null = Assert-HubService
    $verb = $Operation.Substring('service.'.Length)
    $controller = Join-Path $program 'bin\dc24h-service-controller.exe'
    $json = & $controller $verb
    if ($LASTEXITCODE) {
        $errorCode = ($json | ConvertFrom-Json -AsHashtable)['error']
        switch -CaseSensitive ($errorCode) {
            'outcome_unknown' { Deny 503 'outcome_unknown' }
            { $_ -cin 'already_active', 'already_inactive', 'busy' } { Deny 409 'service_refused' }
            default { Deny 503 'service_unavailable' }
        }
    }
    return $json | ConvertFrom-Json -AsHashtable
}

function Read-PolicyValues([string]$Source, $Locations) {
    $result = @{}
    $section = ''
    foreach ($line in ($Source -split '\r?\n')) {
        $text = $line.TrimStart([char]0xfeff).Trim()
        if ($text -cmatch '^\[\s*([a-z0-9_]+)\s*\]$') { $section = $Matches[1]; continue }
        if ($text -cnotmatch '^([a-z0-9_]+)\s*=\s*(.*)$') { continue }
        $name, $value = $Matches[1], $Matches[2]
        foreach ($key in $Locations.Keys) {
            if ($section -ceq $Locations[$key][0] -and $name -ceq $Locations[$key][1]) { $result[$key] = $value }
        }
    }
    return $result
}

function Edit-PolicyValue([string]$Source, [string]$SectionName, [string]$Name, [string]$Value) {
    $section = ''
    $lines = $Source -split '(?<=\n)'
    for ($index = 0; $index -lt $lines.Count; $index++) {
        $line = $lines[$index]
        $text = $line.TrimStart([char]0xfeff).Trim()
        if ($text -cmatch '^\[\s*([a-z0-9_]+)\s*\]$') { $section = $Matches[1]; continue }
        if ($section -cne $SectionName -or $text -cnotmatch '^([a-z0-9_]+)\s*=') { continue }
        if ($Matches[1] -cne $Name) { continue }
        $suffix = if ($line.EndsWith("`r`n")) { "`r`n" } elseif ($line.EndsWith("`n")) { "`n" } else { '' }
        $lines[$index] = "$Name = $Value$suffix"
        return ($lines -join '')
    }
    $separator = if ($Source.EndsWith("`n")) { '' } else { "`n" }
    return "$Source$separator[$SectionName]`n$Name = $Value`n"
}

function Invoke-Configuration([string]$Operation) {
    $null = Assert-HubService
    $null = Assert-ManagedLeaf $hubRoot $hubConfig $managedHubSids
    $json = Read-Metadata $hubConfig
    $ini = $json.Contains('protocol_file')
    $file = if ($ini) { Assert-ManagedLeaf $hubRoot (Get-StateFile $hubRoot $json['protocol_file']) $managedHubSids } else { $hubConfig }
    if ((Get-PlainPath $file).Length -gt 65536) { Deny 409 'invalid_config' }
    $source = $utf8.GetString([IO.File]::ReadAllBytes($file))
    $revision = (Get-Hash $file).ToLowerInvariant()
    $fields = [ordered]@{ network_max_connections = '1024'; network_idle_timeout = '600'; logging_level = 'info'; general_language = 'us' }
    $locations = [ordered]@{ network_max_connections = @('network', 'max_connections'); network_idle_timeout = @('network', 'idle_timeout');
        logging_level = @('logging', 'level'); general_language = @('general', 'language') }
    if ($ini) {
        $current = Read-PolicyValues $source $locations
        foreach ($key in $current.Keys) { $fields[$key] = $current[$key] }
    } else {
        foreach ($key in $locations.Keys) {
            $name = $locations[$key][1]
            if ($key -ceq 'logging_level') { $name = 'log_level' }
            if ($json.Contains($name)) { $fields[$key] = [string]$json[$name] }
        }
    }
    $previous = Join-Path $privateRoot 'configuration.previous.json'
    $pending = Join-Path $privateRoot 'configuration.pending.json'
    if (Test-Path -LiteralPath $pending) {
        $incomplete = Read-Metadata (Assert-ManagedLeaf $privateRoot $pending $admins)
        if ($incomplete['path'] -ceq $file -and $incomplete['successor'] -ceq $revision) { [IO.File]::Move($pending, $previous, $true) }
        else { Remove-Item -LiteralPath $pending -Force }
    }
    $history = if (Test-Path -LiteralPath $previous) { Read-Metadata (Assert-ManagedLeaf $privateRoot $previous $admins) } else { $null }
    $result = [ordered]@{ schema = 1; restart_required = $true; revision = $revision; values = $fields
        rollback_available = $null -ne $history -and $history['path'] -ceq $file -and $history['successor'] -ceq $revision }
    if ($Operation -ceq 'configuration.read') { Assert-Fields; return $result }
    if ($request['revision'] -cne $revision) { Deny 409 'stale_configuration' }
    $idleConfirmation = @()
    if ($request.Contains('confirm_idle_off')) {
        if ($Operation -ceq 'configuration.validate' -or $request['confirm_idle_off'] -cne '1') { Deny 400 'bad_request' }
        $idleConfirmation = @('confirm_idle_off')
    }
    if ($Operation -ceq 'configuration.restore') {
        Assert-Fields (@('revision') + $idleConfirmation)
        if (!$result['rollback_available']) { Deny 409 'rollback_unavailable' }
        $candidate = $history['contents']
        $previousIdle = if ($ini) { (Read-PolicyValues $candidate $locations)['network_idle_timeout'] }
            else { [string]($candidate | ConvertFrom-Json -AsHashtable)['idle_timeout'] }
        if ($previousIdle -ceq '0' -and !$idleConfirmation.Count) {
            Deny 400 'confirmation_required'
        }
    } else {
        $changes = @($request.Keys | Where-Object { $_ -cnotin 'operation', 'revision', 'confirm_idle_off' })
        Assert-Fields (@('revision') + $idleConfirmation + $changes)
        if (!$changes.Count) { Deny 400 'bad_request' }
        if ($Operation -ceq 'configuration.write' -and $request['network_idle_timeout'] -ceq '0' -and !$idleConfirmation.Count) {
            Deny 400 'confirmation_required'
        }
        $candidate = $source
        foreach ($key in $changes) {
            $value = $request[$key]
            if (!$locations.Contains($key) -or ($key -ceq 'network_max_connections' -and ($value -notmatch '^[1-9][0-9]{0,4}$' -or [int]$value -gt 65535)) -or
                ($key -ceq 'network_idle_timeout' -and ($value -notmatch '^([1-9][0-9]{0,5}|0)$' -or [int]$value -gt 86400)) -or
                ($key -ceq 'logging_level' -and $value -cnotin 'info', 'warning', 'error', 'off') -or
                ($key -ceq 'general_language' -and $value -cnotin 'pl', 'us')) { Deny 400 'invalid_config' }
            if ($ini) {
                $section, $name = $locations[$key]
                $candidate = Edit-PolicyValue $candidate $section $name $value
            } else {
                $name = $locations[$key][1]
                if ($key -ceq 'logging_level') { $name = 'log_level' }
                $json[$name] = if ($key -cin 'network_max_connections', 'network_idle_timeout') { [int]$value } else { $value }
                $candidate = $json | ConvertTo-Json -Depth 10
            }
        }
    }
    $work = [guid]::NewGuid().ToString('N')
    $checkJson = Join-Path $hubRoot ".check-$work.json"
    $checkIni = Join-Path ([IO.Path]::GetDirectoryName($file)) ".check-$work.ini"
    try {
        if ($ini) {
            Write-Durable $checkIni $candidate
            $json['protocol_file'] = [IO.Path]::GetRelativePath($hubRoot, $checkIni)
            Write-Durable $checkJson ($json | ConvertTo-Json -Depth 10)
        } else { Write-Durable $checkJson $candidate }
        & (Join-Path $program 'bin\dc24h.exe') --config $checkJson --check-config *> $null
        if ($LASTEXITCODE) { Deny 409 'invalid_config' }
        if ($Operation -ceq 'configuration.validate') { return $result }
        $successor = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($utf8.GetBytes($candidate))).ToLowerInvariant()
        if ($successor -ceq $revision) { return $result }
        $record = @{ path = $file; successor = $successor; contents = $source }
        Publish-Text $pending ($record | ConvertTo-Json -Depth 4 -Compress)
        if ((Get-Hash $file).ToLowerInvariant() -cne $revision) { Deny 409 'stale_configuration' }
        Publish-Text $file $candidate -KeepAcl
        [IO.File]::Move($pending, $previous, $true)
        return @{ schema = 1; restart_required = $true; revision = $successor; values = @{}; rollback_available = $true }
    } finally {
        foreach ($test in $checkJson, $checkIni) {
            if (Test-Path -LiteralPath $test) { Remove-Item -LiteralPath $test -Force }
        }
    }
}

try {
    if (!$IsWindows) { throw 'Expected Windows' }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    if ($LocalOperator) {
        if (![Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'Expected elevated Administrator'
        }
    } elseif ($identity.User.Value -ne $admins[0]) { throw 'Expected LocalSystem' }
    $line = [Console]::ReadLine()
    if (!$line -or $line.Length -gt 16384) { Deny 400 'bad_request' }
    $request = $line | ConvertFrom-Json -AsHashtable -Depth 5
    if ($request -isnot [Collections.IDictionary] -or $request['operation'] -isnot [string]) { Deny 400 'bad_request' }
    $lock = [Threading.Mutex]::new($false, 'Global\dc24h-install-v1')
    try { $owned = $lock.WaitOne(0) } catch [Threading.AbandonedMutexException] { $owned = $true }
    if (!$owned) { Deny 409 'busy' }
    Initialize-PrivateRoot
    $operation = $request['operation']
    if ($LocalOperator -and $operation -cnotmatch '^(?:service\.(?:status|start|stop|restart)|configuration\.(?:read|validate|write|restore))$') {
        Deny 400 'bad_request'
    }
    $result = switch -Casesensitive -Wildcard ($operation) {
        'certificates.status' { Assert-Fields; Certificate-Status }
        'certificates.set' { Set-Certificate }
        'renewal.*' { Renewal $operation }
        'service.*' { Service-Control $operation }
        'configuration.*' { Invoke-Configuration $operation }
        default { Deny 400 'bad_request' }
    }
    $response = @{ status = 200; body = $result }
} catch { $response = $failure }
finally {
    if ($owned) { $lock.ReleaseMutex() }
    if ($lock) { $lock.Dispose() }
}
[Console]::OutputEncoding = $utf8
[Console]::WriteLine(($response | ConvertTo-Json -Depth 16 -Compress))
