#requires -Version 7.2
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Build,
    [Parameter(Mandatory)][string]$Destination,
    [string]$Runtime = 'C:\msys64\ucrt64\bin',
    [string]$Objdump = (Join-Path $Runtime 'objdump.exe')
)
$ErrorActionPreference = 'Stop'
$location = $ExecutionContext.SessionState.Path.CurrentFileSystemLocation.ProviderPath
$root = [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($Destination, $location))
$archive = "$root.zip"
if ((Test-Path -LiteralPath $root) -or (Test-Path -LiteralPath $archive)) {
    throw 'Select an unused staging directory'
}
# Stage beside the final path so both publications can use same-volume moves.
$work = Join-Path ([IO.Path]::GetDirectoryName($root)) ('.dc24h-package-' + [Guid]::NewGuid().ToString('N'))
$staged = Join-Path $work 'package'
$stagedZip = Join-Path $work 'package.zip'
$null = New-Item -ItemType Directory -Path $work
try {
    $payload = Join-Path $staged 'payload'
    cmake --install $Build --prefix $payload --config Release
    if ($LASTEXITCODE) { throw 'Windows staging failed' }
    $profile = Get-Content -Raw -LiteralPath "$payload/profile.json" | ConvertFrom-Json
    $dist = Join-Path $payload 'webadmin/dist'
    $panel = Get-Content -Raw -LiteralPath "$dist/.dc24h-build.json" | ConvertFrom-Json -AsHashtable
    if ($panel.version -cne $profile.version -or $panel.schema -ne 1 -or !$panel.files.Contains('index.html')) {
        throw 'Wrong panel build'
    }
    $entries = 0
    foreach ($file in Get-ChildItem -LiteralPath $dist -File -Recurse -Force) {
        $key = [IO.Path]::GetRelativePath($dist, $file.FullName).Replace('\', '/')
        if ($key -ceq '.dc24h-build.json') { continue }
        if (!$panel.files.Contains($key) -or (Get-FileHash -LiteralPath $file.FullName).Hash -ne $panel.files[$key]) {
            throw "Unexpected or modified WebAdmin file $key"
        }
        ++$entries
    }
    if ($entries -ne $panel.files.Count) { throw 'Incomplete WebAdmin manifest' }
    # Resolve transitive imports from this UCRT64 prefix only. System DLLs stay on the host.
    $queue = [Collections.Generic.Queue[string]]::new()
    foreach ($executable in (Get-ChildItem -LiteralPath "$payload/bin" -File | Where-Object Extension -in '.exe', '.node')) {
        $queue.Enqueue($executable.FullName)
    }
    while ($queue.Count) {
        $binary = $queue.Dequeue()
        $imports = & $Objdump -p $binary
        if ($LASTEXITCODE) { throw 'Cannot inspect imports' }
        foreach ($line in $imports) {
            if ($line -notmatch '^\s*DLL Name:\s+([A-Za-z0-9._+-]+\.dll)\s*$') { continue }
            $name = $Matches[1]
            $source = Join-Path $Runtime $name
            $target = Join-Path "$payload/bin" $name
            if (Test-Path -LiteralPath $target) { continue }
            if (!(Test-Path -LiteralPath $source -PathType Leaf)) {
                if ($name -like 'lib*.dll' -or $name -ieq 'zlib1.dll') { throw "Missing UCRT64 runtime import $name" }
                continue
            }
            Copy-Item -LiteralPath $source -Destination $target
            $queue.Enqueue($target)
        }
    }
    Copy-Item -LiteralPath "$PSScriptRoot/install.ps1" -Destination $staged
    $maintenance = New-Item -ItemType Directory -Path (Join-Path $payload 'maintenance')
    Copy-Item -LiteralPath "$PSScriptRoot/backup.ps1", "$PSScriptRoot/backup-archive.ps1",
        "$PSScriptRoot/install-service-operations.ps1", "$PSScriptRoot/deploy-certificate.ps1",
        "$PSScriptRoot/maintenance.psm1" -Destination $maintenance.FullName
    if (Test-Path -LiteralPath "$payload/bin/dc24h-account-admin.exe") {
        Copy-Item -LiteralPath "$PSScriptRoot/install-stage4.ps1", "$PSScriptRoot/stage4-runtime.example.json",
            "$PSScriptRoot/install-remote.ps1", "$PSScriptRoot/stage4-host-maintenance.ps1",
            "$PSScriptRoot/stage4-certificate-maintenance.ps1",
            "$PSScriptRoot/public-proxy-tls.psm1", "$PSScriptRoot/deploy-public-certificate.ps1",
            "$PSScriptRoot/bootstrap.psm1", "$PSScriptRoot/setup.example.json" `
            -Destination $maintenance.FullName
    }
    $files = [ordered]@{}
    foreach ($file in Get-ChildItem -LiteralPath $payload -Recurse -Force | Sort-Object FullName) {
        if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Unexpected reparse point $($file.FullName)" }
        if ($file.PSIsContainer) { continue }
        $key = [IO.Path]::GetRelativePath($payload, $file.FullName).Replace('\', '/')
        $files[$key] = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
    }
    [ordered]@{ schema = 1; version = $profile.version; files = $files } | ConvertTo-Json -Depth 4 |
        Set-Content -Encoding utf8NoBOM -LiteralPath "$staged/inventory.json"

    [IO.Compression.ZipFile]::CreateFromDirectory($staged, $stagedZip)
    [IO.Directory]::Move($staged, $root)
    [IO.File]::Move($stagedZip, $archive)
} finally {
    # If only the directory moved, put it back before removing our staging area.
    if (!(Test-Path -LiteralPath $staged) -and (Test-Path -LiteralPath $stagedZip -PathType Leaf)) {
        try {
            [IO.Directory]::Move($root, $staged)
        } catch {
            throw "Could not roll back package directory '$root'. The staged archive remains at '$stagedZip'. $($_.Exception.Message)"
        }
    }
    try {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction Stop
    } catch {
        Write-Warning "Could not remove package staging directory '$work'. $($_.Exception.Message)"
    }
}
Get-FileHash -LiteralPath $archive
