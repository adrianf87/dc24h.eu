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
