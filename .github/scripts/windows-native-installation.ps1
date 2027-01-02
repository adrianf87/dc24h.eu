    $env:MYSQL_PWD = $password
    for ($i = 0; $i -lt 60; ++$i) {
        if ($db.HasExited) { throw 'MariaDB exited during startup' }
        & "$bin/mariadb.exe" --no-defaults --host=127.0.0.1 --port=16119 --user=root --execute='SELECT 1' 2>$null
        if (!$LASTEXITCODE) { break }
        Start-Sleep 1
    }
    if ($LASTEXITCODE) { throw 'MariaDB startup timed out' }
    @"
CREATE DATABASE dc24h CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;
CREATE USER 'dc24h'@'127.0.0.1' IDENTIFIED BY '$password';
GRANT ALL ON dc24h.* TO 'dc24h'@'127.0.0.1';
"@ | & "$bin/mariadb.exe" --no-defaults --host=127.0.0.1 --port=16119 --user=root
    if ($LASTEXITCODE) { throw 'Cannot prepare temporary schema' }
    Remove-Item Env:MYSQL_PWD
    $settings.database = @{ user = 'dc24h'; name = 'dc24h'; port = 16119; password_file = 'db.password' }
    $settings | ConvertTo-Json | Set-Content "$root/config.json" -Encoding utf8NoBOM
    $message = & $noDbHub --config "$root/config.json" --check-database 2>&1
    if ($LASTEXITCODE -ne 1 -or "$message" -cne 'This hub was built without MariaDB') {
        throw 'The database-free hub accepted a database profile or failed unexpectedly'
    }
    $message = & $hub --config "$root/config.json" --check-database
    if ($LASTEXITCODE -or $message -cne 'Database connection OK') { throw 'Windows database check failed' }
    $level = $candidateProfile.hub_migration
    $message = & $hub --config "$root/config.json" --migrate
    if ($LASTEXITCODE -or $message -cne "Applied migrations $level") { throw 'Unexpected migration result' }
    $message = & $hub --config "$root/config.json" --migrate-database
    if ($LASTEXITCODE -or $message -cne 'Applied migrations 0') { throw 'Repeated migration changed the schema' }
    $message = & $hub --config "$root/config.json" --database-status
    if ($LASTEXITCODE -or $message -cne "Database schema version=$level latest=$level pending=0 dirty=no") {
        throw 'Windows database migration status does not match the package'
    }
    # Provision an Owner with the installed command and distinct private credentials.
    $owner = "$full/payload/bin/dc24h-owner.exe"
    @'
[database]
enabled = on
host = 127.0.0.1
port = 16119
name = dc24h
user = dc24h
password_file = db.password
'@ | Set-Content -LiteralPath "$root/maintenance.ini" -Encoding utf8NoBOM
    $ini = Get-Content -Raw -LiteralPath "$root/maintenance.ini"
    foreach ($token in 'api.token', 'DB.PASSWORD') {
        Set-Content -LiteralPath "$root/probe.ini" -Encoding utf8NoBOM -Value @($ini, '[api]', 'enabled = on', "token_file = $token")
        $message = & $hub --config "$root/probe.ini" --show-configuration 2>&1
        if ($token -ceq 'api.token') {
            if ($LASTEXITCODE -or !("$message" | ConvertFrom-Json).database.enabled) { throw 'Windows refused distinct INI credentials' }
        } elseif ($LASTEXITCODE -ne 1 -or "$message" -cne 'Windows service tokens require distinct paths') {
            throw 'Windows INI profile did not separate the API token'
        }
    }
    New-TestSecret "$root/owner.password"
    New-TestSecret "$root/owner.adc-password"
    [IO.File]::WriteAllText("$root/owner.adc-key", [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)).ToLowerInvariant())
    Protect-Secret "$root/owner.adc-key"
    $probe = $settings.Clone()
    $probe.database = $settings.database.Clone()
    $probe.database.account_key_file = 'owner.adc-key'
    $probe | ConvertTo-Json | Set-Content "$root/probe.json" -Encoding utf8NoBOM
    & $hub --config "$root/probe.json" --check-config
    if ($LASTEXITCODE) { throw 'Windows refused a JSON profile with distinct credentials' }
    foreach ($alias in 'API.TOKEN', './db.password', 'server.key') {
        $probe.database.account_key_file = $alias
        $probe | ConvertTo-Json | Set-Content "$root/probe.json" -Encoding utf8NoBOM
        $message = & $hub --config "$root/probe.json" --show-configuration 2>&1
        if ($LASTEXITCODE -ne 1 -or "$message" -cne 'ADC authentication key must use a separate private file') {
            throw 'Windows JSON profile did not separate the ADC authentication key'
        }
    }
    $probe.database.Remove('account_key_file')
    $probe.api_token_file = 'DB.PASSWORD'
    $probe | ConvertTo-Json | Set-Content "$root/probe.json" -Encoding utf8NoBOM
    $message = & $hub --config "$root/probe.json" --show-configuration 2>&1
    if ($LASTEXITCODE -ne 1 -or "$message" -cne 'Windows service tokens require distinct paths') {
        throw 'Windows JSON profile did not separate the API token'
    }
    $provisioned = & $owner --config "$root/maintenance.ini" --bootstrap WinOwner --password-file "$root/owner.password" --confirm-stopped
    if ($LASTEXITCODE -or ($provisioned | Select-Object -Last 1) -notmatch '^owner_id=[1-9]\d* owner_revision=1$') {
        throw 'Windows Owner bootstrap failed'
    }
    $enrolled = & $owner --config "$root/maintenance.ini" --hub-enroll-owner WinOwner --nickname WinOwner `
        --cid 2OAQNIXGXYDKKV5VMUWQJMEYEFQ64QPULDCLPTI --adc-key-file "$root/owner.adc-key" `
        --password-file "$root/owner.password" --adc-password-file "$root/owner.adc-password"
    if ($LASTEXITCODE -or ($enrolled | Select-Object -Last 1) -notmatch '^owner_id=[1-9]\d* owner_revision=[1-9]\d*$') {
        throw 'Windows Owner ADC enrollment failed'
    }
    npm --prefix webadmin run test:integration -- $hub $root
    if ($LASTEXITCODE) { throw 'Windows MariaDB integration failed' }

    # Occupy the default port to fail a clean installation after publication.
    # Run it in another process to close SCM handles before retrying.
    $programFiles = Get-Item -LiteralPath $env:ProgramFiles -Force
    if ($programFiles -isnot [IO.DirectoryInfo] -or ($programFiles.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        (Get-ChildItem -LiteralPath $programFiles.FullName -Filter 'dc24h.stage-*' -Force)) {
        throw 'Expected an empty staging directory baseline before the failed-installation fixture'
    }
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 1511)
    $listener.ExclusiveAddressUse = $true
    $listener.Start()
    $installErrors = "$root/install-errors.txt"
    try {
        $installFailure = Start-Process pwsh -ArgumentList '-NoProfile', '-NonInteractive', '-File', "`"$full/install.ps1`"" `
            -RedirectStandardError $installErrors -Wait -PassThru
    } finally { $listener.Stop() }
    $installDiagnostic = Get-Content -Raw -LiteralPath $installErrors
    if (!$installFailure.ExitCode -or $installDiagnostic -notmatch 'Hub startup check failed\.' -or
        (Get-Service dc24h -ErrorAction SilentlyContinue) -or
        (Test-Path -LiteralPath $state) -or (Test-Path -LiteralPath $program)) {
        Write-Host $installDiagnostic
        throw 'The first-install test requires a startup failure after publication and complete rollback'
    }
    $candidateResidue = @(Get-ChildItem -LiteralPath $programFiles.FullName -Filter 'dc24h.stage-*' -Force)
    if ($candidateResidue.Count -gt 1 -or ($candidateResidue.Count -eq 1 -and !(Test-QualificationFixtureStage $candidateResidue[0]))) {
        throw 'Unexpected staging residue from the failed-installation fixture'
    }
    if ($StagedPackages -and (Get-CimInstance Win32_OperatingSystem).BuildNumber -eq '17763') {
        Initialize-Build95GuestFixture $previous $program $state $oldVersion
    } else {
        & "$previous/install.ps1"
    }
    Stop-Service dc24h
    # Use a non-default token path and keep mutable state outside the payload.
    Move-Item -LiteralPath "$state/api.token" -Destination "$state/status.token"
    Copy-Item "$root/db.password" "$state/db.password"
    Copy-Item "$root/server.pem" "$state/adcs.pem"
    Copy-Item "$root/server.key" "$state/adcs.key"
    foreach ($secret in "$state/db.password", "$state/adcs.key") {
        icacls.exe $secret /setowner '*S-1-5-32-544' | Out-Null
        if ($LASTEXITCODE) { throw 'Cannot assign the service file owner' }
    }
    $serviceConfig = @{ adc_port = 16117; adcs_port = 16118; certificate = 'adcs.pem'; private_key = 'adcs.key';
        api_token_file = 'status.token'; database = $settings.database }
    $serviceConfig | ConvertTo-Json | Set-Content "$state/dc24h.json" -Encoding utf8NoBOM
    Start-Service dc24h
    Restart-Service dc24h
    $stateFiles = "$state/dc24h.json", "$state/status.token", "$state/db.password"
    $before = (Get-FileHash $stateFiles).Hash -join ','
    $acls = (Get-Acl -LiteralPath $stateFiles).Sddl -join ','
    $oldInventory = (Get-FileHash "$state/inventory.json").Hash
    $runningProcess = (Get-CimInstance Win32_Service -Filter "Name='dc24h'").ProcessId
    $plan = & "$full/install.ps1" -UpgradePlan | ConvertFrom-Json
    if ($plan.installed_version -cne $oldVersion -or $plan.candidate_version -cne $newVersion -or
        $plan.hub_status -cne 'Running' -or 'bin/dc24h.exe' -cnotin $plan.changed -or
        $runningProcess -ne (Get-CimInstance Win32_Service -Filter "Name='dc24h'").ProcessId -or
        $oldInventory -ne (Get-FileHash "$state/inventory.json").Hash) {
        throw 'Upgrade plan did not describe the verified payload change without changing the installed service'
    }
    $env:MYSQL_PWD = $password
    try {
        & "$bin/mariadb.exe" --no-defaults --host=127.0.0.1 --port=16119 --user=dc24h dc24h `
            --execute="INSERT INTO dc24h_accounts (name, created_at, updated_at) VALUES ('upgrade-preservation', 1, 1)"
        if ($LASTEXITCODE) { throw 'Cannot create disposable account state' }
    } finally { Remove-Item Env:MYSQL_PWD }
    # A package without Connector/C fails its service startup after the swap.
    $refused = $false
    try { & "$minimal/install.ps1" }
    catch {
        if ($_.Exception.Message -notlike 'Hub startup check failed.*') { throw }
        $refused = $true
    }
    if (!$refused -or (Get-Service dc24h).Status -ne 'Running') { throw 'Rollback failed' }
    $snapshot = & "$program/bin/dc24h.exe" --status "$state/status.token"
    if ($LASTEXITCODE -or ($snapshot | ConvertFrom-Json).server.version -ne $oldVersion -or
        (Get-FileHash $oldHub).Hash -ne (Get-FileHash "$program/bin/dc24h.exe").Hash -or
        $oldInventory -ne (Get-FileHash "$state/inventory.json").Hash -or
        $before -ne ((Get-FileHash $stateFiles).Hash -join ',') -or
        $acls -ne ((Get-Acl -LiteralPath $stateFiles).Sddl -join ',')) {
        throw 'Rollback changed the previous installation'
    }

    # A successful replacement health-checks the service and restores its previous stopped state.
    Stop-Service dc24h
    & "$full/install.ps1"
    if ((Get-Service dc24h).Status -ne 'Stopped' -or
        (Get-FileHash $hub).Hash -ne (Get-FileHash "$program/bin/dc24h.exe").Hash -or
        (Get-Content -Raw -LiteralPath "$state/inventory.json" | ConvertFrom-Json).version -ne $newVersion -or
        $before -ne ((Get-FileHash $stateFiles).Hash -join ',') -or
        $acls -ne ((Get-Acl -LiteralPath $stateFiles).Sddl -join ',')) {
        throw 'Upgrade changed service state or mutable files'
    }
    Start-Service dc24h
    $controller = "$program/bin/dc24h-service-controller.exe"
    foreach ($operation in 'status', 'restart', 'stop', 'start') {
        $oldServiceProcess = $null
        try {
            if ($operation -in 'restart', 'stop') {
                $oldProcessId = (Get-CimInstance Win32_Service -Filter "Name='dc24h'").ProcessId
                $oldServiceProcess = Get-Process -Id $oldProcessId
                $null = $oldServiceProcess.Handle
            }
            $output = & $controller $operation
            if ($LASTEXITCODE) { throw "Native service controller failed: $operation" }
            $result = $output | ConvertFrom-Json
            $expected = if ($operation -eq 'stop') { 'inactive' } else { 'active' }
            if ($result.active_state -ne $expected -or
                ($operation -eq 'status' -and (!$result.available -or $result.schema -ne 1 -or $result.unit -ne 'dc24h')) -or
                ($operation -ne 'status' -and ($result.operation -ne $operation -or $result.outcome -ne 'succeeded')) -or
                ($oldServiceProcess -and !$oldServiceProcess.HasExited)) {
                throw "Unexpected native service controller result: $operation"
            }
        } finally { if ($oldServiceProcess) { $oldServiceProcess.Dispose() } }
    }
    $env:MYSQL_PWD = $password
    try {
        $account = & "$bin/mariadb.exe" --no-defaults --host=127.0.0.1 --port=16119 --user=dc24h --batch --skip-column-names dc24h `
            --execute="SELECT name FROM dc24h_accounts WHERE name = 'upgrade-preservation'"
        if ($LASTEXITCODE -or $account -ne 'upgrade-preservation') { throw 'Upgrade changed SQL account state' }
    } finally { Remove-Item Env:MYSQL_PWD }

    $renew = "$program/maintenance/deploy-certificate.ps1"
    $invalidConfig = (Get-Content -Raw -LiteralPath "$root/leaf.cnf").Replace('CA:FALSE', 'CA:TRUE')
    Set-Content -LiteralPath "$root/ca.cnf" -Value $invalidConfig -Encoding ascii
    foreach ($profile in 'leaf', 'ca') {
        & "$runtime/openssl.exe" req -x509 -newkey rsa:2048 -nodes -days 1 -config "$root/$profile.cnf" `
          -out "$root/renewed-$profile.pem" -keyout "$root/renewed-$profile.key"
        if ($LASTEXITCODE) { throw 'Cannot create disposable renewal pair' }
        Protect-Secret "$root/renewed-$profile.pem"
        Protect-Secret "$root/renewed-$profile.key"
    }
    $pair = "$state/adcs.pem", "$state/adcs.key"
    $originalPair = (Get-FileHash $pair).Hash -join ','
    $refused = $false
    try { & $renew -CertificatePem "$root/renewed-ca.pem" -PrivateKeyPem "$root/renewed-ca.key" }
    catch { $refused = $_.Exception.Message -like '*previous certificate was restored*' }
    if (!$refused -or $originalPair -ne ((Get-FileHash $pair).Hash -join ',') -or
        (Test-Path -LiteralPath "$state/.tls-deploy-pending")) { throw 'ADCS renewal did not roll back' }
    & $renew -CertificatePem "$root/renewed-leaf.pem" -PrivateKeyPem "$root/renewed-leaf.key"
    $installedPair = (Get-FileHash $pair).Hash -join ','
    if ($originalPair -eq $installedPair -or
        $installedPair -ne ((Get-FileHash "$root/renewed-leaf.pem", "$root/renewed-leaf.key").Hash -join ',')) {
        throw 'ADCS renewal did not replace the configured pair'
    }
    '' | & "$runtime/openssl.exe" s_client -connect 127.0.0.1:16118 -servername localhost `
        -CAfile "$root/renewed-leaf.pem" -verify_hostname localhost -verify_return_error -brief -no_ign_eof
    if ($LASTEXITCODE) { throw 'ADCS is not serving the renewed leaf' }
