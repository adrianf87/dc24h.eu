#requires -Version 7.4
# Disposable GitHub-hosted server only. Never run service tests on a live installation.
$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or !$env:RUNNER_TEMP -or !$IsWindows) {
    throw 'Windows integration requires an isolated hosted runner'
}
$runtime = Join-Path $env:MSYS_ROOT 'ucrt64/bin'
$root = Join-Path $env:RUNNER_TEMP 'dc24h test'
$full = Join-Path $env:RUNNER_TEMP 'dc24h-windows-x64'
$minimal = Join-Path $env:RUNNER_TEMP 'dc24h-no-db'
$previous = Join-Path $env:RUNNER_TEMP 'dc24h-build92'
$state = Join-Path $env:ProgramData 'dc24h'
$program = Join-Path $env:ProgramFiles 'dc24h'
if ((Get-Service dc24h -ErrorAction SilentlyContinue) -or (Test-Path $state) -or (Test-Path $program)) {
    throw 'Expected an empty server'
}
New-Item -ItemType Directory -Path $root | Out-Null
& ./packaging/windows/package.ps1 -Build build-win -Destination $full -Runtime $runtime
& ./packaging/windows/package.ps1 -Build build-no-db -Destination $minimal -Runtime $runtime
& ./windows-build92/packaging/windows/package.ps1 -Build build-win92 -Destination $previous -Runtime $runtime
& "$full/install.ps1" -VerifyOnly
$installLock = [Threading.Mutex]::new($false, 'Global\dc24h-install-v1')
if (!$installLock.WaitOne(0)) { throw 'Unexpected installer lock on empty runner' }
try {
    # A separate process must not touch the live installation while another
    # installer owns the mutex (mutex acquisition is reentrant on one thread).
    $errors = "$root/installer-lock-errors.txt"
    $blocked = Start-Process pwsh -ArgumentList '-NoProfile', '-NonInteractive', '-File', "`"$full/install.ps1`"" `
        -RedirectStandardError $errors -Wait -PassThru
    if (!$blocked.ExitCode -or (Get-Content -Raw -LiteralPath $errors) -notmatch 'Another dc24h installer is running' -or
        (Get-Service dc24h -ErrorAction SilentlyContinue) -or (Test-Path $state) -or (Test-Path $program)) {
        throw 'Concurrent installer was not safely refused'
    }
} finally {
    $installLock.ReleaseMutex()
    $installLock.Dispose()
}
$hub = "$full/payload/bin/dc24h.exe"
$noDbHub = "$minimal/payload/bin/dc24h.exe"
$oldHub = "$previous/payload/bin/dc24h.exe"
$oldVersion = '0.9.20-rc.2+build.92'
$newVersion = (Get-Content -Raw -LiteralPath "$full/payload/profile.json" | ConvertFrom-Json).version
if ($newVersion -eq $oldVersion) { throw 'Upgrade requires a distinct previous release' }

# Create secrets outside the checkout. The broad and linked cases contain
# copies of an otherwise valid token so only the file checks can refuse them.
$userSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
function Protect-Secret([string]$File) {
    icacls.exe $File /inheritance:r /grant:r "*${userSid}:(F)" '*S-1-5-18:(F)' '*S-1-5-32-544:(F)' | Out-Null
    if ($LASTEXITCODE) { throw 'Cannot set private fixture ACL' }
}
function New-TestSecret([string]$File) {
    [IO.File]::WriteAllText($File, [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)))
    Protect-Secret $File
}
New-TestSecret "$root/api.token"
New-TestSecret "$root/wrong.token"
New-TestSecret "$root/db.password"
Copy-Item "$root/api.token" "$root/broad.token"
icacls.exe "$root/broad.token" /grant '*S-1-1-0:(R)' | Out-Null
if ($LASTEXITCODE) { throw 'Cannot set broad fixture ACL' }
Copy-Item "$root/api.token" "$root/copy.token"
Protect-Secret "$root/copy.token"
New-Item -ItemType HardLink -Path "$root/linked.token" -Target "$root/copy.token" | Out-Null
New-Item -ItemType SymbolicLink -Path "$root/redirect.token" -Target "$root/api.token" | Out-Null
@'
[req]
prompt=no
distinguished_name=subject
x509_extensions=leaf
[subject]
CN=localhost
[leaf]
basicConstraints=critical,CA:FALSE
subjectAltName=DNS:localhost
extendedKeyUsage=serverAuth
'@ | Set-Content -LiteralPath "$root/leaf.cnf" -Encoding ascii
& "$runtime/openssl.exe" req -x509 -newkey rsa:2048 -nodes -days 1 -config "$root/leaf.cnf" -out "$root/server.pem" -keyout "$root/server.key"
if ($LASTEXITCODE) { throw 'Cannot create the temporary ADCS leaf' }
Protect-Secret "$root/server.key"
$settings = @{
    adc_port = 16117; adcs_port = 16118; certificate = 'server.pem'; private_key = 'server.key'
    api_token_file = 'api.token'; tls_timeout_seconds = 1
}
$settings | ConvertTo-Json | Set-Content "$root/config.json" -Encoding utf8NoBOM
npm --prefix webadmin run test:integration -- $noDbHub $root
if ($LASTEXITCODE) { throw 'Database-free Windows hub failed' }
$settings.address = '::1'
$settings | ConvertTo-Json | Set-Content "$root/config.json" -Encoding utf8NoBOM
npm --prefix webadmin run test:integration -- $noDbHub $root
if ($LASTEXITCODE) { throw 'IPv6 Windows hub failed' }
$settings.address = '127.0.0.1'

$version = '11.4.14'
$archive = "$root/mariadb.zip"
Invoke-WebRequest -Uri "https://archive.mariadb.org/mariadb-$version/winx64-packages/mariadb-$version-winx64.zip" -OutFile $archive
if ((Get-FileHash $archive).Hash -ne '9d9b410eb7b65f6616f29d933d76ee90cf7af4ba179a2d437e0f09f5bf6650df') {
    throw 'Unexpected MariaDB archive'
}
Expand-Archive $archive -DestinationPath $root
$bin = "$root/mariadb-$version-winx64/bin"
$password = Get-Content -Raw "$root/db.password"
& "$bin/mariadb-install-db.exe" "--datadir=$root/data" "--password=$password" --port=16119 --silent
if ($LASTEXITCODE) { throw 'MariaDB bootstrap failed' }
$db = Start-Process "$bin/mariadbd.exe" -ArgumentList '--no-defaults', "--datadir=`"$root/data`"", '--bind-address=127.0.0.1', '--port=16119' -PassThru
try {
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
    foreach ($expected in 14, 0) {
        $message = & $hub --config "$root/config.json" --migrate
        if ($LASTEXITCODE -or $message -ne "Applied migrations $expected") { throw 'Unexpected migration result' }
    }
    npm --prefix webadmin run test:integration -- $hub $root
    if ($LASTEXITCODE) { throw 'Windows MariaDB integration failed' }

    # Occupy the default port to fail a clean installation after publication.
    # Run it in another process to close SCM handles before retrying.
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 1511)
    $listener.ExclusiveAddressUse = $true
    $listener.Start()
    try {
        $installFailure = Start-Process pwsh -ArgumentList '-NoProfile', '-NonInteractive', '-File', "`"$full/install.ps1`"" `
            -RedirectStandardError "$root/install-errors.txt" -Wait -PassThru
    } finally { $listener.Stop() }
    if (!$installFailure.ExitCode -or (Get-Service dc24h -ErrorAction SilentlyContinue) -or
        (Test-Path -LiteralPath $state) -or (Test-Path -LiteralPath $program)) {
        throw 'Failed first installation did not clean up'
    }

    & "$previous/install.ps1"
    Stop-Service dc24h
    # Use a non-default token path and keep mutable state outside the payload.
    Move-Item -LiteralPath "$state/api.token" -Destination "$state/status.token"
    Copy-Item "$root/db.password" "$state/db.password"
    icacls.exe "$state/db.password" /setowner '*S-1-5-32-544' | Out-Null
    if ($LASTEXITCODE) { throw 'Cannot set service password owner' }
    $serviceConfig = @{ adc_port = 16117; api_token_file = 'status.token'; database = $settings.database }
    $serviceConfig | ConvertTo-Json | Set-Content "$state/dc24h.json" -Encoding utf8NoBOM
    Start-Service dc24h
    Restart-Service dc24h
    $stateFiles = "$state/dc24h.json", "$state/status.token", "$state/db.password"
    $before = (Get-FileHash $stateFiles).Hash -join ','
    $acls = (Get-Acl -LiteralPath $stateFiles).Sddl -join ','
    $oldInventory = (Get-FileHash "$state/inventory.json").Hash
    $env:MYSQL_PWD = $password
    try {
        & "$bin/mariadb.exe" --no-defaults --host=127.0.0.1 --port=16119 --user=dc24h dc24h `
            --execute="INSERT INTO dc24h_accounts (name, created_at, updated_at) VALUES ('upgrade-preservation', 1, 1)"
        if ($LASTEXITCODE) { throw 'Cannot create disposable account state' }
    } finally { Remove-Item Env:MYSQL_PWD }
    # Build 93 without Connector/C fails its service startup after the swap.
    $refused = $false
    try { & "$minimal/install.ps1" } catch { $refused = $true }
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
    $env:MYSQL_PWD = $password
    try {
        $account = & "$bin/mariadb.exe" --no-defaults --host=127.0.0.1 --port=16119 --user=dc24h --batch --skip-column-names dc24h `
            --execute="SELECT name FROM dc24h_accounts WHERE name = 'upgrade-preservation'"
        if ($LASTEXITCODE -or $account -ne 'upgrade-preservation') { throw 'Upgrade changed SQL account state' }
    } finally { Remove-Item Env:MYSQL_PWD }
    $env:DC24H_API_TOKEN_FILE = Join-Path $state 'status.token'
    $panel = Start-Process node -ArgumentList "`"$program/webadmin/windows-local.mjs`"" -PassThru
    try {
        Start-Sleep 2
        $status = Invoke-RestMethod 'http://127.0.0.1:5173/admin-api/v1/status'
        $html = Invoke-WebRequest 'http://127.0.0.1:5173/'
        if (!$status.database.enabled -or !$status.server.core_running -or $status.server.version -ne $newVersion -or
            $html.Content -notmatch 'data-webadmin-mode="windows-read-only"') { throw 'Missing live read-only panel' }
    } finally { if (!$panel.HasExited) { Stop-Process -Id $panel.Id } }
} finally {
    if (Get-Service dc24h -ErrorAction SilentlyContinue) {
        Stop-Service dc24h -ErrorAction SilentlyContinue
        sc.exe delete dc24h
    }
    if (!$db.HasExited) { Stop-Process -Id $db.Id }
    Remove-Item Env:MYSQL_PWD -ErrorAction SilentlyContinue
    Remove-Item Env:DC24H_API_TOKEN_FILE -ErrorAction SilentlyContinue
}
