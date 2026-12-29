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
$state = Join-Path $env:ProgramData 'dc24h'
$program = Join-Path $env:ProgramFiles 'dc24h'
if ((Get-Service dc24h -ErrorAction SilentlyContinue) -or (Test-Path $state) -or (Test-Path $program)) {
    throw 'Expected an empty server'
}
New-Item -ItemType Directory -Path $root | Out-Null
& ./packaging/windows/package.ps1 -Build build-win -Destination $full -Runtime $runtime
& ./packaging/windows/package.ps1 -Build build-no-db -Destination $minimal -Runtime $runtime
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

    & "$full/install.ps1"
    Stop-Service dc24h
    # Keep mutable configuration and SQL outside both release payloads.
    Copy-Item "$root/db.password" "$state/db.password"
    icacls.exe "$state/db.password" /setowner '*S-1-5-32-544' | Out-Null
    if ($LASTEXITCODE) { throw 'Cannot set service password owner' }
    $serviceConfig = @{ adc_port = 16117; api_token_file = 'api.token'; database = $settings.database }
    $serviceConfig | ConvertTo-Json | Set-Content "$state/dc24h.json" -Encoding utf8NoBOM
    Start-Service dc24h
    Restart-Service dc24h
    $before = (Get-FileHash "$state/dc24h.json", "$state/api.token", "$state/db.password").Hash -join ','
    & "$full/install.ps1"
    # The second real executable cannot open the configured SQL database.
    # This forces failure after the directory swap, exercising restoration.
    $refused = $false
    try { & "$minimal/install.ps1" } catch { $refused = $true }
    if (!$refused -or (Get-Service dc24h).Status -ne 'Running') { throw 'Rollback failed' }
    if ((Get-FileHash $hub).Hash -ne (Get-FileHash "$program/bin/dc24h.exe").Hash -or
        $before -ne ((Get-FileHash "$state/dc24h.json", "$state/api.token", "$state/db.password").Hash -join ',')) {
        throw 'Rollback changed the previous installation'
    }
    $panel = Start-Process node -ArgumentList "`"$program/webadmin/windows-local.mjs`"" -PassThru
    try {
        Start-Sleep 2
        $status = Invoke-RestMethod 'http://127.0.0.1:5173/admin-api/v1/status'
        if (!$status.database.enabled -or !$status.server.core_running) { throw 'Missing live panel status' }
    } finally { if (!$panel.HasExited) { Stop-Process -Id $panel.Id } }
} finally {
    if (Get-Service dc24h -ErrorAction SilentlyContinue) {
        Stop-Service dc24h -ErrorAction SilentlyContinue
        sc.exe delete dc24h
    }
    if (!$db.HasExited) { Stop-Process -Id $db.Id }
    Remove-Item Env:MYSQL_PWD -ErrorAction SilentlyContinue
}
