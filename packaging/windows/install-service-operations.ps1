function Invoke-ServiceControl {
    & "$env:SystemRoot/System32/sc.exe" @args
    if ($LASTEXITCODE) { throw 'Cannot configure the dc24h service' }
}

function Move-InstallDirectory([string]$From, [string]$To) {
    for ($attempt = 1; ; ++$attempt) {
        try {
            [IO.Directory]::Move($From, $To)
            return
        } catch {
            $code = $_.Exception.GetBaseException().HResult -band 0xffff
            if ($attempt -gt 5 -or $code -notin 5, 32, 33 -or
                !(Test-Path -LiteralPath $From -PathType Container) -or (Test-Path -LiteralPath $To)) {
                throw
            }
            Start-Sleep -Seconds $attempt
        }
    }
}

function Assert-HubVersion([string]$Directory, [string]$Expected) {
    $version = & "$Directory/bin/dc24h.exe" --version
    if ($LASTEXITCODE -or $version -cne "dc24h.eu $Expected") { throw 'Unexpected hub version' }
}

function Get-StatusToken {
    $config = Join-Path $data 'dc24h.json'
    Assert-PlainPath $config
    $settings = Get-Content -Raw -LiteralPath $config | ConvertFrom-Json -AsHashtable
    $path = $settings['api_token_file']
    if ($path -isnot [string] -or [string]::IsNullOrWhiteSpace($path)) {
        throw 'Configure api_token_file to enable the service health check'
    }
    return [IO.Path]::GetFullPath($path, $data)
}

function Wait-ForServiceTransition($Controller, [string]$Pending) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $Controller.Refresh()
    while ($Controller.Status -eq $Pending -and $timer.Elapsed -lt $serviceTimeout) {
        Start-Sleep -Milliseconds 250
        $Controller.Refresh()
    }
    if ($Controller.Status -eq $Pending) { throw "Timed out waiting for $($Controller.Name) ($Pending)" }
}

function Stop-CheckedService([string]$Name) {
    $controller = Get-Service -Name $Name
    Wait-ForServiceTransition $controller 'StartPending'
    $processId = (Get-CimInstance Win32_Service -Filter "Name='$Name'").ProcessId
    $process = if ($processId) { Get-Process -Id $processId -ErrorAction SilentlyContinue }
    if ($controller.Status -notin 'Stopped', 'StopPending') {
        Stop-Service -InputObject $controller -NoWait
    }
    $controller.WaitForStatus('Stopped', $serviceTimeout)
    if ($process -and !$process.WaitForExit([int]$serviceTimeout.TotalMilliseconds)) {
        throw "Timed out waiting for $Name to release its files"
    }
}

function Start-CheckedService([string]$Name) {
    $controller = Get-Service -Name $Name
    Wait-ForServiceTransition $controller 'StopPending'
    if ($controller.Status -ne 'Running') {
        if ($controller.Status -eq 'Stopped') { $controller.Start() }
        Wait-ForServiceTransition $controller 'StartPending'
    }
    if ($controller.Status -ne 'Running') { throw "$Name failed to start" }
}

function Start-CheckedHub([string]$ExpectedVersion, [string]$Token) {
    Start-CheckedService dc24h
    $state = & "$program/bin/dc24h.exe" --status $Token
    if ($LASTEXITCODE -or ($state | ConvertFrom-Json).server.version -cne $ExpectedVersion) {
        throw 'Hub did not report the expected version'
    }
}

function Get-Stage4Services($Inventory) {
    foreach ($entry in @{ name = 'dc24h-remote'; executable = 'dc24h-webadmin-service.exe'; account = 'NT SERVICE\dc24h-remote' },
        @{ name = 'dc24h-webadmin'; executable = 'dc24h-webadmin-service.exe'; account = 'NT SERVICE\dc24h-webadmin' },
        @{ name = 'dc24h-maintenance'; executable = 'dc24h-maintenance.exe'; account = 'LocalSystem' },
        @{ name = 'dc24h-stage4'; executable = 'dc24h-account-admin.exe'; account = 'NT SERVICE\dc24h-stage4' }) {
        $name = $entry.name
        $state = Get-CimInstance Win32_Service -Filter "Name='$name'"
        if (!$state) { continue }
        $prefix = '"{0}\bin\{1}" --' -f $program, $entry.executable
        if (!$state.PathName.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) -or
            $state.StartName -ne $entry.account -or !$Inventory.files.Contains("bin/$($entry.executable)")) {
            throw "Incompatible Stage IV service $name"
        }
        $status = (Get-Service -Name $name).Status
        if ($status -notin 'Running', 'Stopped') { throw "Wait for $name to finish its transition before upgrading" }
        [pscustomobject]@{ Name = $name; Running = $status -eq 'Running' }
    }
}

function Write-UpgradePlan($Previous, $Candidate, $Profile, $Companions) {
    $added = @($Candidate.files.Keys | Where-Object { !$Previous.files.Contains($_) } | Sort-Object)
    $removed = @($Previous.files.Keys | Where-Object { !$Candidate.files.Contains($_) } | Sort-Object)
    $changed = @($Candidate.files.Keys | Where-Object {
        $Previous.files.Contains($_) -and $Previous.files[$_] -cne $Candidate.files[$_]
    } | Sort-Object)
    [ordered]@{
        schema = 1; installed_version = $Previous.version; candidate_version = $Candidate.version
        hub_migration = $Profile.hub_migration; webadmin_migration = $Profile.webadmin_migration
        hub_status = [string](Get-Service dc24h).Status; companion_services = @($Companions)
        added = $added; changed = $changed; removed = $removed
    } | ConvertTo-Json -Depth 5
}
