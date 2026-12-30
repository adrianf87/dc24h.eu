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

function Hub-Pair {
    $null = Assert-HubService
    $settings = Read-Metadata (Assert-ManagedLeaf $hubRoot $hubConfig $managedHubSids)
    if (!$settings['certificate'] -or !$settings['private_key']) { return $null }
    $cert = Assert-ManagedLeaf $hubRoot (Get-StateFile $hubRoot $settings['certificate']) $managedHubSids
    $key = Assert-ManagedLeaf $hubRoot (Get-StateFile $hubRoot $settings['private_key']) $managedHubSids
    return @{
        Certificate = $cert; Key = $key
        Leaf = [Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPemFile($cert, $key)
    }
}

function Gateway-Settings {
    Assert-PrivateEntry (Get-PlainPath $gatewayRoot) $managedGatewaySids
    return Read-Metadata (Assert-ManagedLeaf $gatewayRoot $gatewayConfig $managedGatewaySids)
}

function Gateway-Leaf($Settings) {
    return [Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($Settings['tls']['certificate'], $Settings['tls']['key'])
}

function Get-Names($Cert) {
    $san = $Cert.Extensions['2.5.29.17']
    if (!$san) { Deny 409 'invalid_certificate' }
    $names = [Security.Cryptography.X509Certificates.X509SubjectAlternativeNameExtension]::new($san.RawData, $san.Critical)
    return @($names.EnumerateDnsNames() | ForEach-Object { $_.ToLowerInvariant() }) +
        @($names.EnumerateIPAddresses() | ForEach-Object { $_.ToString() }) | Sort-Object -Unique -CaseSensitive
}

function Get-CertificateDomain($Cert) {
    $domain = @(Get-Names $Cert | Where-Object { $_ -cmatch '^[a-z0-9][a-z0-9.-]{0,252}$' } | Select-Object -First 1)
    if (!$domain.Count) { Deny 409 'invalid_certificate' }
    return $domain[0]
}

function Remove-GatewayTlsCheck([string]$Work) {
    $executable = Join-Path $Work 'node.exe'
    for ($attempt = 0; ; ++$attempt) {
        try {
            [IO.File]::Delete($executable)
            [IO.Directory]::Delete($Work)
            return
        } catch [IO.IOException], [UnauthorizedAccessException] {
            if ($attempt -ge 20) { Deny 503 'not_ready_or_unavailable' }
            Start-Sleep -Milliseconds 100
        }
    }
}

function Test-GatewayTlsContext([string]$Certificate, [string]$Key, [string]$ProxyCa) {
    $runtime = Join-Path $env:ProgramFiles 'nodejs'
    $node = Join-Path $runtime 'node.exe'
    Assert-LocalPath $node
    $trustedInstallers = $admins + 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
    $read = [int]([Security.AccessControl.FileSystemRights]'ReadAndExecute,Synchronize')
    $create = [int]([Security.AccessControl.FileSystemRights]'CreateFiles,CreateDirectories')
    foreach ($path in $env:ProgramFiles, $runtime, $node) {
        $acl = Get-Acl -LiteralPath $path
        $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
        if ($descriptor.Owner.Value -notin $trustedInstallers -or !$descriptor.DiscretionaryAcl) { Deny 503 'invalid_config' }
        $allowed = if ($path -eq $node) { $read } else { $read -bor $create }
        foreach ($ace in $descriptor.DiscretionaryAcl) {
            if ($ace.AceType -eq 'AccessDenied' -or ($ace.AceFlags -band [Security.AccessControl.AceFlags]::InheritOnly)) { continue }
            if ($ace.AceType -ne 'AccessAllowed' -or
                ($ace.SecurityIdentifier.Value -notin $trustedInstallers -and ($ace.AccessMask -band (-bnot $allowed)))) {
                Deny 503 'invalid_config'
            }
        }
    }
    $pem = @{ cert = $Certificate; key = $Key; ca = $ProxyCa } | ConvertTo-Json -Compress
    if ($utf8.GetByteCount($pem) -gt 65536) { Deny 409 'invalid_certificate' }
    $entry = @'
const { createSecureContext } = require('node:tls');
(async () => {
    const chunks = [];
    let bytes = 0;
    for await (const chunk of process.stdin) {
        bytes += chunk.length;
        if (bytes > 65536) process.exit(2);
        chunks.push(chunk);
    }
    try {
        const { cert, key, ca } = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        createSecureContext({ cert, key, ca, minVersion: 'TLSv1.2' });
    } catch { process.exitCode = 2; }
})().catch(() => { process.exitCode = 3; });
'@
    # Users may create entries next to the standard Node installation. Launch
    # the protected executable copy from a private directory for DLL lookup.
    $work = Join-Path $privateRoot ('tls-check-' + [Guid]::NewGuid().ToString('N'))
    $null = New-PrivateDirectory $work
    try {
        $executable = Join-Path $work 'node.exe'
        Copy-Bytes $node $executable
        $start = [Diagnostics.ProcessStartInfo]::new($executable)
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.RedirectStandardInput = $true
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        $start.StandardInputEncoding = $utf8
        $start.WorkingDirectory = $work
        $start.Environment.Clear()
        $start.Environment['SystemRoot'] = $env:SystemRoot
        foreach ($argument in '--input-type=commonjs', '--eval', $entry) { $start.ArgumentList.Add($argument) }
        $process = [Diagnostics.Process]::Start($start)
        try {
            $process.StandardInput.AutoFlush = $true
            if (!$process.StandardInput.WriteAsync($pem).Wait(4000)) { Deny 503 'not_ready_or_unavailable' }
            $process.StandardInput.Close()
            if (!$process.WaitForExit(4000)) { Deny 503 'not_ready_or_unavailable' }
            if ($process.ExitCode -eq 2) { Deny 409 'invalid_certificate' }
            if ($process.ExitCode -ne 0) { Deny 503 'not_ready_or_unavailable' }
        } finally {
            try {
                if (!$process.HasExited) {
                    $process.Kill($true)
                    $null = $process.WaitForExit(1000)
                }
            } finally { $process.Dispose() }
        }
    } finally {
        # Windows can keep the executable briefly locked after Node exits.
        Remove-GatewayTlsCheck $work
    }
}

function Certificate-Status {
    $pair = Hub-Pair
    $gateway = Gateway-Settings
    $proxy = Get-ManagedPublicProxy $gateway['origin']
    $gatewayLeaf = if ($proxy) {
        [Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPemFile($proxy.certificate, $proxy.key)
    } else { Gateway-Leaf $gateway }
    $savedFile = Join-Path $privateRoot 'certificate-sources.json'
    $saved = if (Test-Path -LiteralPath $savedFile) { Read-Metadata (Assert-ManagedLeaf $privateRoot $savedFile $admins) } else { @{} }
    $result = @{ hub = $null; webadmin = $null }
    try {
        foreach ($target in 'hub', 'webadmin') {
            $leaf = if ($target -ceq 'hub') { if ($pair) { $pair.Leaf } } else { $gatewayLeaf }
            if (!$leaf) { continue }
            $source = if ($target -ceq 'webadmin' -and $proxy) { 'public-webadmin' } else { $target }
            $root = Join-Path $privateRoot "certificates\$source"
            $entry = $saved[$source]
            $result[$target] = @{
                domain = Get-CertificateDomain $leaf
                mode = if ($entry) { $entry['mode'] } else { 'custom' }
                directory = if ($entry -and $entry['mode'] -ceq 'letsencrypt') { $entry['directory'] } else { Join-Path $root 'custom' }
                staged_directory = $root
            }
        }
        return $result
    } finally {
        if ($pair) { $pair.Leaf.Dispose() }
        $gatewayLeaf.Dispose()
    }
}

function Set-Certificate {
    Assert-Fields @('target', 'mode', 'directory')
    $target, $mode, $directory = $request['target'], $request['mode'], $request['directory']
    if ($target -cnotin 'hub', 'webadmin' -or $mode -cnotin 'custom', 'letsencrypt' -or
        ($mode -ceq 'custom' -and $directory) -or
        ($mode -ceq 'letsencrypt' -and $directory -cnotmatch '^/windows-acme/([a-zA-Z0-9][a-zA-Z0-9_.-]{0,127})(?<!\.)$')) {
        Deny 400 'bad_request'
    }
    $folder = 'custom'
    if ($mode -ceq 'letsencrypt') { $folder = Join-Path 'acme' $directory.Substring('/windows-acme/'.Length) }
    $gateway = if ($target -ceq 'webadmin') { Gateway-Settings }
    $proxy = if ($gateway) { Get-ManagedPublicProxy $gateway['origin'] }
    $selection = if ($proxy) { 'public-webadmin' } else { $target }
    $source = Join-Path $privateRoot "certificates\$selection\$folder"
    $certPath = Assert-ManagedLeaf $privateRoot (Join-Path $source 'certificate.pem') $admins
    $keyPath = Assert-ManagedLeaf $privateRoot (Join-Path $source 'key.pem') $admins
    foreach ($file in $certPath, $keyPath) {
        if ((Get-PlainPath $file).Length -notin 1..24575) { Deny 409 'invalid_certificate' }
    }
    try { $leaf = [Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPemFile($certPath, $keyPath) }
    catch [Security.Cryptography.CryptographicException] { Deny 409 'invalid_certificate' }
    try {
        $now = [DateTime]::UtcNow
        if ($leaf.NotBefore.ToUniversalTime() -gt $now -or $leaf.NotAfter.ToUniversalTime() -le $now) { Deny 409 'invalid_certificate' }
        if ($target -ceq 'hub') {
            & (Join-Path $PSScriptRoot 'deploy-certificate.ps1') -CertificatePem $certPath -PrivateKeyPem $keyPath -Confirm:$false | Out-Null
        } elseif ($proxy) {
            Install-ManagedPublicProxyCertificate $proxy $certPath $keyPath
        } else {
            $previous = Gateway-Leaf $gateway
            try {
                if (Compare-Object @(Get-Names $previous) @(Get-Names $leaf) -CaseSensitive) { Deny 409 'invalid_certificate' }
            } finally { $previous.Dispose() }
            $certificate = [IO.File]::ReadAllText($certPath, $utf8)
            $key = [IO.File]::ReadAllText($keyPath, $utf8)
            if ($certificate -cnotmatch '^-----BEGIN CERTIFICATE-----\r?\n' -or
                $key -cnotmatch '^-----BEGIN (EC |RSA )?PRIVATE KEY-----\r?\n') { Deny 400 'invalid_certificate' }
            Test-GatewayTlsContext $certificate $key $gateway['tls']['proxyCa']
            $gateway['tls']['certificate'] = $certificate
            $gateway['tls']['key'] = $key
            $next = $gateway | ConvertTo-Json -Depth 16 -Compress
            if ($utf8.GetByteCount($next) -gt 65536) { Deny 400 'invalid_certificate' }
            Publish-Text $gatewayConfig $next -KeepAcl
        }
        $savedFile = Join-Path $privateRoot 'certificate-sources.json'
        $saved = if (Test-Path -LiteralPath $savedFile) { Read-Metadata (Assert-ManagedLeaf $privateRoot $savedFile $admins) } else { @{} }
        $saved[$selection] = @{ mode = $mode; directory = $directory }
        Publish-Text $savedFile ($saved | ConvertTo-Json -Depth 4 -Compress)
    } finally { $leaf.Dispose() }
    return Certificate-Status
}

function Get-DateSeconds([DateTime]$Date) {
    if ($Date.Year -lt 1970) { return $null }
    return [DateTimeOffset]::new($Date).ToUnixTimeSeconds()
}

function Get-RenewalTask {
    $task = Get-ScheduledTask -TaskPath '\dc24h\' -TaskName 'ADCS renewal' -ErrorAction SilentlyContinue
    if (!$task) { return $null }
    Assert-LocalPath (Join-Path $env:ProgramFiles 'win-acme\wacs.exe')
    $actions = @($task.Actions)
    if ($actions.Count -ne 1 -or $actions[0].Execute -ne (Join-Path $env:ProgramFiles 'win-acme\wacs.exe') -or
        $actions[0].Arguments -cne '--renew' -or $task.Principal.UserId -notin 'SYSTEM', 'NT AUTHORITY\SYSTEM', 'S-1-5-18') {
        Deny 503 'invalid_config'
    }
    return $task
}

function Test-RenewalReadiness {
    if ((Get-Service -Name 'dc24h').Status -ne 'Running' -or
        (Test-Path -LiteralPath (Join-Path $hubRoot '.tls-deploy-pending'))) { return $false }
    try {
        $settings = Read-Metadata (Assert-ManagedLeaf $hubRoot $hubConfig $managedHubSids)
        $token = Assert-ManagedLeaf $hubRoot (Get-StateFile $hubRoot $settings['api_token_file']) $managedHubSids
        $output = & (Join-Path $program 'bin\dc24h.exe') --ready $token 2>$null
        return !$LASTEXITCODE -and (($output | ConvertFrom-Json -AsHashtable)['status'] -ceq 'ready')
    } catch { return $false }
}

function Renewal-Status($Task) {
    $pair = Hub-Pair
    $now = [DateTime]::UtcNow
    $report = [ordered]@{
        schema = 1; configured = $null -ne $Task; enabled = $false; ready = $false; schedule = 'unknown'; certificate = $null
        certificate_status = 'unavailable'; days_remaining = $null; next_check = $null; checked_at = Get-DateSeconds $now
        last_attempt = $null; last_renewal = $null; apache = 'unavailable'; hub = 'unavailable'
        readiness_error = 'not_configured'; renewal_error = $null; request_error = $null; public_https_managed = $false
    }
    if (Test-Path -LiteralPath (Join-Path $privateRoot 'public-proxy.json')) {
        $gateway = Gateway-Settings
        $proxy = Get-ManagedPublicProxy $gateway['origin']
        $report['public_https_managed'] = $true
        $proxyLeaf = [Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPemFile($proxy.certificate, $proxy.key)
        try {
            $report['apache'] = if (Test-ManagedPublicProxyPeer $proxy $proxyLeaf) { 'applied' } else { 'mismatch' }
        } finally { $proxyLeaf.Dispose() }
    }
    if ($pair) {
        $leaf = $pair.Leaf
        try {
            $days = ($leaf.NotAfter.ToUniversalTime() - $now).TotalDays
            $report['certificate'] = @{
                hostname = Get-CertificateDomain $leaf; issuer = ($leaf.Issuer -replace '[\x00-\x1f\x7f-\x9f]', ' ').Substring(0, [Math]::Min(256, $leaf.Issuer.Length))
                not_before = Get-DateSeconds $leaf.NotBefore; not_after = Get-DateSeconds $leaf.NotAfter
            }
            $report['days_remaining'] = [long][Math]::Floor($days)
            $report['certificate_status'] = if ($days -le 0) { 'expired' } elseif ($now -lt $leaf.NotBefore.ToUniversalTime()) { 'invalid' }
                elseif ($days -lt 30) { 'expiring' } else { 'valid' }
        } finally { $leaf.Dispose() }
        $receiptPath = Join-Path $hubRoot 'tls-reload.json'
        if (Test-Path -LiteralPath $receiptPath) {
            $receipt = Read-Metadata (Assert-ManagedLeaf $hubRoot $receiptPath $admins)
            if ($receipt['schema'] -eq 1 -and $receipt['reloaded_at'] -is [long] -and
                $receipt['reloaded_at'] -ge 0 -and $receipt['reloaded_at'] -le $report['checked_at']) {
                $report['last_renewal'] = $receipt['reloaded_at']
                if ($receipt['certificate_sha256'] -ceq (Get-Hash $pair.Certificate) -and
                    (Get-Service -Name 'dc24h').Status -eq 'Running') { $report['hub'] = 'applied' }
            }
        }
    }
    if ($Task) {
        $taskInfo = Get-ScheduledTaskInfo -TaskPath '\dc24h\' -TaskName 'ADCS renewal'
        $report['enabled'] = [string]$Task.State -in 'Ready', 'Running', 'Queued'
        $report['schedule'] = if ($report['enabled']) { 'active' } elseif ($Task.State -eq 'Disabled') { 'disabled' } else { 'inconsistent' }
        $report['next_check'] = Get-DateSeconds $taskInfo.NextRunTime
        $report['last_attempt'] = Get-DateSeconds $taskInfo.LastRunTime
        if ($report['last_attempt'] -and $Task.State -ne 'Running' -and $taskInfo.LastTaskResult -ne 0) { $report['renewal_error'] = 'certbot_failed' }
        $hubReady = $null -ne $pair -and (Test-RenewalReadiness)
        $publicReady = !$report['public_https_managed'] -or $report['apache'] -ceq 'applied'
        $report['ready'] = $hubReady -and $publicReady
        $report['readiness_error'] = if (!$hubReady) { 'hub_reload_unavailable' } elseif (!$publicReady) { 'services_not_verified' }
    }
    return $report
}

function Renewal([string]$Operation) {
    Assert-Fields
    $task = Get-RenewalTask
    if ($Operation -cin 'renewal.status', 'renewal.check') { return (Renewal-Status $task) }
    if (!$task) { Deny 409 'not_configured' }
    switch ($Operation) {
        'renewal.enable' { Enable-ScheduledTask -TaskPath '\dc24h\' -TaskName 'ADCS renewal' | Out-Null }
        'renewal.disable' { Disable-ScheduledTask -TaskPath '\dc24h\' -TaskName 'ADCS renewal' | Out-Null }
        'renewal.run' {
            $report = Renewal-Status $task
            if ($task.State -ne 'Ready' -or !$report['ready']) { Deny 409 'services_not_verified' }
            # The task's PEM deployment hook must acquire the same maintenance mutex.
            $script:lock.ReleaseMutex()
            $script:owned = $false
            Start-ScheduledTask -TaskPath '\dc24h\' -TaskName 'ADCS renewal'
            return $report
        }
    }
    return (Renewal-Status (Get-RenewalTask))
}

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
