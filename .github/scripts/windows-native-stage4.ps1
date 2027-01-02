    $env:DC24H_API_TOKEN_FILE = Join-Path $state 'status.token'
    $panel = Start-Process node -ArgumentList "`"$program/webadmin/windows-local.mjs`"" -PassThru
    try {
        Start-Sleep 2
        $status = Invoke-RestMethod 'http://127.0.0.1:5173/admin-api/v1/status'
        $html = Invoke-WebRequest 'http://127.0.0.1:5173/'
        if (!$status.database.enabled -or !$status.server.core_running -or $status.server.version -ne $newVersion -or
            $html.Content -notmatch 'data-webadmin-mode="windows-read-only"') { throw 'Missing live read-only panel' }
    } finally { if (!$panel.HasExited) { Stop-Process -Id $panel.Id } }

    Stop-Service dc24h
    $null = New-Item -ItemType Directory -Path "$state/policy"
    @'
[network]
listen = 127.0.0.1:16117
adcs_listen = 127.0.0.1:16118
[chat]
motd_file = ../motd.txt
'@ | Set-Content -LiteralPath "$state/policy/hub.ini" -Encoding utf8NoBOM
    Set-Content -LiteralPath "$state/motd.txt" -Value 'Windows recovery fixture' -Encoding utf8NoBOM
    $serviceConfig.Remove('adc_port')
    $serviceConfig.Remove('adcs_port')
    $serviceConfig.protocol_file = 'policy/hub.ini'
    $serviceConfig | ConvertTo-Json | Set-Content -LiteralPath "$state/dc24h.json" -Encoding utf8NoBOM
    & "$program/bin/dc24h.exe" --config "$state/dc24h.json" --check-config
    if ($LASTEXITCODE) { throw 'The Windows recovery fixture has invalid protocol settings' }
    $recoveryFiles = 'dc24h.json', 'status.token', 'db.password', 'adcs.pem', 'adcs.key', 'policy/hub.ini', 'motd.txt'
    $recoveryHashes = (Get-FileHash -LiteralPath @($recoveryFiles | ForEach-Object { Join-Path $state $_ })).Hash -join ','
    $backupTool = "$program/maintenance/backup.ps1"
    $archivePath = & $backupTool -Action Create -Name qualification -MariaDbBin $bin `
        -SqlUser root -SqlPasswordFile "$root/db.password"
    & $backupTool -Action Verify -Name qualification
    $scratchPort = 16120
    $scratchData = "$root/recovery-db"
    & "$bin/mariadb-install-db.exe" "--datadir=$scratchData" "--password=$password" "--port=$scratchPort" --silent
    if ($LASTEXITCODE) { throw 'Cannot prepare disposable recovery instance' }
    $scratch = Start-Process "$bin/mariadbd.exe" -ArgumentList '--no-defaults', "--datadir=`"$scratchData`"", `
        '--bind-address=127.0.0.1', "--port=$scratchPort", '--event-scheduler=OFF' -PassThru
    try {
        $env:MYSQL_PWD = $password
        for ($i = 0; $i -lt 60; ++$i) {
            if ($scratch.HasExited) { throw 'Recovery MariaDB exited during startup' }
            & "$bin/mariadb.exe" --no-defaults --host=127.0.0.1 "--port=$scratchPort" --user=root --execute='SELECT 1' 2>$null
            if (!$LASTEXITCODE) { break }
            Start-Sleep 1
        }
        if ($LASTEXITCODE) { throw 'Recovery MariaDB startup timed out' }
        & "$bin/mariadb.exe" --no-defaults --host=127.0.0.1 "--port=$scratchPort" --user=root `
            --execute='CREATE DATABASE dc24h CHARACTER SET utf8mb4 COLLATE utf8mb4_bin'
        if ($LASTEXITCODE) { throw 'Cannot prepare the empty recovery schema' }
        $restored = & $backupTool -Action Restore -Name qualification -RestoreName recovered -RestorePort $scratchPort `
            -MariaDbBin $bin -SqlUser root -SqlPasswordFile "$root/db.password"
        $account = & "$bin/mariadb.exe" --no-defaults --host=127.0.0.1 "--port=$scratchPort" --user=root `
            --batch --skip-column-names dc24h --execute="SELECT name FROM dc24h_accounts WHERE name = 'upgrade-preservation'"
        if ($LASTEXITCODE -or $account -ne 'upgrade-preservation' -or
            $recoveryHashes -ne ((Get-FileHash -LiteralPath @($recoveryFiles | ForEach-Object { Join-Path $restored $_ })).Hash -join ',') -or
            (Get-Service dc24h).Status -ne 'Stopped') { throw 'Windows backup recovery changed managed state' }

        $refused = $false
        try {
            & $backupTool -Action Restore -Name qualification -RestoreName nonempty -RestorePort $scratchPort `
                -MariaDbBin $bin -SqlUser root -SqlPasswordFile "$root/db.password"
        } catch { $refused = $_.Exception.Message -like '*empty dedicated MariaDB schema*' }
        if (!$refused) { throw 'Recovery accepted a non-empty database' }
        Add-Content -LiteralPath "$archivePath/state/status.token" -Value 'modified fixture'
        $refused = $false
        try { & $backupTool -Action Verify -Name qualification } catch { $refused = $_.Exception.Message -like '*modified backup file*' }
        if (!$refused) { throw 'Recovery accepted a modified archive' }

        # Exercise the portable DC24HBK1 codec on the same isolated MariaDB instance.
        Import-Module -Name "$program/maintenance/maintenance.psm1" -Scope Local
        $native = "$program/bin/dc24h.exe"
        $nativeDirectory = Join-Path $root 'native-backup'
        $null = New-PrivateDirectory $nativeDirectory
        $nativeArchive = Join-Path $nativeDirectory 'hub.bk'
        $nativeResult = & $native --config "$state/dc24h.json" --backup-database $nativeArchive
        if ($LASTEXITCODE -or $nativeResult -notmatch '^Database backup written bytes=[1-9][0-9]*$') {
            throw 'Windows portable database backup failed'
        }
        $binary = [IO.File]::ReadAllBytes($nativeArchive)
        if ($binary.Length -le 48 -or [Text.Encoding]::ASCII.GetString($binary, 0, 8) -cne 'DC24HBK1') {
            throw 'Windows portable database backup has an unexpected format'
        }
        $verificationPattern = "\ADatabase backup verified schema=$($candidateProfile.hub_migration) bytes=$($binary.Length) rows=[1-9][0-9]*\z"
        foreach ($verificationBinary in $native, $noDbHub) {
            $verified = & $verificationBinary --verify-database-backup $nativeArchive 2>&1
            if ($LASTEXITCODE -ne 0 -or $verified -isnot [string] -or $verified -cnotmatch $verificationPattern) {
                throw 'Windows offline database backup verification failed'
            }
        }
        $originalHash = (Get-FileHash -LiteralPath $nativeArchive).Hash
        & $native --config "$state/dc24h.json" --backup-database $nativeArchive *> $null
        if (!$LASTEXITCODE -or (Get-FileHash -LiteralPath $nativeArchive).Hash -cne $originalHash) {
            throw 'Windows portable backup overwrote an existing archive'
        }
        $connectionArguments = @('--no-defaults', '--host=127.0.0.1', "--port=$scratchPort", '--user=root')
        & "$bin/mariadb.exe" @connectionArguments '--execute=CREATE DATABASE dc24h_native_recovery CHARACTER SET utf8mb4 COLLATE utf8mb4_bin'
        if ($LASTEXITCODE) { throw 'Cannot prepare the portable recovery schema' }
        $nativeConfig = Join-Path $nativeDirectory 'restore.json'
        @{ database = @{ name = 'dc24h_native_recovery'; user = 'root'; port = $scratchPort; password_file = '../db.password' } } |
            ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $nativeConfig -Encoding utf8NoBOM
        & $native --config $nativeConfig --migrate | Out-Null
        if ($LASTEXITCODE) { throw 'Cannot migrate the empty portable recovery schema' }

        $invalidArchive = Join-Path $nativeDirectory 'modified.bk'
        $binary[$binary.Length - 1] = $binary[-1] -bxor 1
        [IO.File]::WriteAllBytes($invalidArchive, $binary)
        Set-RoleFileAcl $invalidArchive
        $invalidVerification = & $native --verify-database-backup $invalidArchive 2>&1
        if ($LASTEXITCODE -ne 1 -or [string]$invalidVerification -cne 'Database backup refused') {
            throw 'Windows offline database backup verification did not safely reject modified contents'
        }
        & $native --config $nativeConfig --restore-database $invalidArchive *> $null
        if (!$LASTEXITCODE) { throw 'Windows portable restore accepted a modified archive' }
        $broadArchive = Join-Path $nativeDirectory 'broad.bk'
        Copy-Bytes $nativeArchive $broadArchive
        Set-RoleFileAcl $broadArchive
        icacls.exe $broadArchive /grant '*S-1-1-0:(R)' | Out-Null
        if ($LASTEXITCODE) { throw 'Cannot create permissive Windows archive fixture' }
        & $native --verify-database-backup $broadArchive *> $null
        if ($LASTEXITCODE -ne 1) { throw 'Windows offline database backup verification accepted a public ACL' }
        & $native --config $nativeConfig --restore-database $broadArchive *> $null
        if (!$LASTEXITCODE) { throw 'Windows portable restore accepted an archive with a public ACL' }
        $nativeRestored = & $native --config $nativeConfig --restore-database $nativeArchive
        if ($LASTEXITCODE -or $nativeRestored -notmatch '^Database backup restored rows=[1-9][0-9]*$') {
            throw 'Windows portable database restore failed'
        }
        $accountQuery = "--execute=SELECT name FROM dc24h_accounts WHERE name='upgrade-preservation'"
        $nativeAccount = & "$bin/mariadb.exe" @connectionArguments --batch --skip-column-names dc24h_native_recovery $accountQuery
        if ($LASTEXITCODE -or $nativeAccount -cne 'upgrade-preservation') { throw 'Portable restore omitted fixture data' }
        & $native --config $nativeConfig --restore-database $nativeArchive *> $null
        if (!$LASTEXITCODE) { throw 'Portable restore accepted a non-empty schema' }
    } finally { if (!$scratch.HasExited) { Stop-Process -Id $scratch.Id } }

    # Keep Stage IV SQL changes after the upgrade and backup checks.
    New-TestSecret "$root/stage4.token"
    New-TestSecret "$root/stage4-db.password"
    New-TestSecret "$root/stage4-gateway.password"
    New-TestSecret "$root/stage4-live.token"
    $liveSettings = Join-Path $root 'stage4-live'
    $null = New-Item -ItemType Directory -Path $liveSettings
    Protect-Secret $liveSettings
    Set-Content -LiteralPath "$liveSettings/profile.txt" -Encoding utf8NoBOM -Value @('name=Windows Stage IV', 'description=', 'topic=')
    Set-Content -LiteralPath "$liveSettings/hublist.ini" -Encoding utf8NoBOM -Value @('[hublist]', 'enabled=off')
    foreach ($filename in 'profile.txt', 'hublist.ini') { Protect-Secret "$liveSettings/$filename" }
    $liveProtocol = @"
[network]
listen = 127.0.0.1:16123
adcs_listen = 127.0.0.1:16124
[hub]
profile_file = stage4-live/profile.txt
language_directory = $(Join-Path $program 'languages')
[hublist]
settings_file = stage4-live/hublist.ini
"@
    Set-Content -LiteralPath "$root/stage4-live.ini" -Encoding utf8NoBOM -Value $liveProtocol
    $liveDatabase = $settings.database.Clone()
    $liveDatabase.account_key_file = 'owner.adc-key'
    @{
        api_token_file = 'api.token'; live_token_file = 'stage4-live.token'
        protocol_file = 'stage4-live.ini'; certificate = 'server.pem'; private_key = 'server.key'; database = $liveDatabase
    } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath "$root/stage4-live.json" -Encoding utf8NoBOM
    $stage4Api = @'
[api]
enabled = on
token_file = stage4.token
'@
    $accountConfig = (Get-Content -Raw -LiteralPath "$root/maintenance.ini") + "`n" + $stage4Api
    Set-Content -LiteralPath "$root/stage4-uninitialized.ini" -Encoding utf8NoBOM -Value $accountConfig
    $accountConfig = $accountConfig.Replace('user = dc24h', 'user = dc24h_stage4_auth').Replace('password_file = db.password', 'password_file = stage4-db.password')
    Set-Content -LiteralPath "$root/stage4.ini" -Encoding utf8NoBOM -Value $accountConfig
    foreach ($filename in 'stage4.ini', 'stage4-uninitialized.ini') { Protect-Secret "$root/$filename" }
    [IO.File]::WriteAllText("$root/stage4-runtime.json", "{`"fixture`":true}`r`n")
    Protect-Secret "$root/stage4-runtime.json"
    $accounts = Join-Path $program 'bin\dc24h-account-admin.exe'
    $adcFixture = (Resolve-Path -LiteralPath 'build-win/adc_authentication_tests.exe').Path
    $previousPath = $env:PATH
    $priorDisposable = $env:DC24H_DISPOSABLE_WINDOWS_FIXTURE
    $priorTestOpenSsl = $env:DC24H_TEST_OPENSSL
    $env:PATH = "$runtime;$env:PATH"
    Push-Location webadmin
    try {
        if ($StagedPackages) { $env:DC24H_DISPOSABLE_WINDOWS_FIXTURE = '1' }
        $env:DC24H_TEST_OPENSSL = Join-Path $runtime 'openssl.exe'
        & $env:DC24H_TEST_OPENSSL version
        if ($LASTEXITCODE) { throw 'Windows WebAdmin TLS tests require UCRT64 OpenSSL' }
        node --import tsx --test tests/windows-local-accounts.test.ts tests/windows-maintenance.test.ts `
            tests/windows-stage4-database.test.ts tests/windows-stage4-runtime.test.ts
        if ($LASTEXITCODE) { throw 'Windows WebAdmin account, maintenance or Stage IV contracts failed' }
        if ($QualifyRemoteWebAdmin) {
            node --import tsx --test tests/remote-windows-http.test.ts
            if ($LASTEXITCODE) { throw 'Windows Remote WebAdmin HTTPS contract failed' }
        }
        node --import tsx tests/windows-stage4-hub.ts $accounts $root $adcFixture
    } finally {
        Pop-Location
        $env:PATH = $previousPath
        $env:DC24H_DISPOSABLE_WINDOWS_FIXTURE = $priorDisposable
        $env:DC24H_TEST_OPENSSL = $priorTestOpenSsl
    }
    if ($LASTEXITCODE) { throw 'Windows Stage IV account integration failed' }
