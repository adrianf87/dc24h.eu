#requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string]$SourceSha,
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [ValidatePattern('^[0-9]+$')][string]$RunId = '1',
    [ValidatePattern('^[0-9]+$')][string]$RunAttempt = '1',
    [string]$ProgressFile
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Write-QualificationPhase([string]$Phase, [string]$Message) {
    if ($ProgressFile) {
        [IO.File]::WriteAllText("$ProgressFile.tmp", $Phase)
        [IO.File]::Move("$ProgressFile.tmp", $ProgressFile, $true)
    }
    Write-Host $Message
}

function Invoke-Checked([string]$Command, [string[]]$Arguments) {
    & $Command @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$(Split-Path -Leaf $Command) failed with exit code $LASTEXITCODE"
    }
}

function Get-VerifiedDownload([string]$Uri, [string]$Destination, [string]$Sha256) {
    Invoke-WebRequest -Uri $Uri -OutFile $Destination -TimeoutSec 300 -MaximumRetryCount 3 -RetryIntervalSec 5
    if ((Get-FileHash -LiteralPath $Destination -Algorithm SHA256).Hash -ine $Sha256) {
        throw "Unexpected SHA-256 for $(Split-Path -Leaf $Destination)"
    }
}

$baselineSha = 'd3321c731d1e1ae204a3b117bd0c3b41ac806b15'
$source = (Resolve-Path -LiteralPath "$PSScriptRoot/../..").Path
$baseline = Join-Path $source 'windows-build95'
$os = Get-CimInstance Win32_OperatingSystem
$architecture = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (!$IsWindows -or $os.BuildNumber -ne '17763' -or $os.ProductType -ne 3 -or
    $os.Caption -notmatch '^Microsoft Windows Server 2019\b' -or $architecture -cne 'X64' -or
    !$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Qualification requires an elevated Windows Server 2019 x64 guest'
}

if ((Invoke-Checked git.exe @('-C', $source, 'rev-parse', '--verify', 'HEAD')) -cne $SourceSha -or
    (Invoke-Checked git.exe @('-C', $baseline, 'rev-parse', '--verify', 'HEAD')) -cne $baselineSha) {
    throw 'Unexpected candidate or Build 95 source'
}
Invoke-Checked git.exe @('-C', $source, 'diff', 'HEAD', '--quiet', '--')
Invoke-Checked git.exe @('-C', $baseline, 'diff', 'HEAD', '--quiet', '--')
Write-Host "$($os.Caption) build $($os.BuildNumber), $architecture, source $SourceSha"

Set-Location -LiteralPath $source
$evidence = (New-Item -ItemType Directory -Path $EvidenceDirectory -Force).FullName
$env:RUNNER_TEMP = Join-Path "$env:SystemDrive\" 'dc24h-vm-temp'
$env:MSYS_ROOT = Join-Path "$env:SystemDrive\" 'msys64'
$nodeDirectory = Join-Path $env:ProgramFiles 'nodejs'
foreach ($directory in $env:RUNNER_TEMP, $env:MSYS_ROOT, $nodeDirectory) {
    if (Test-Path -LiteralPath $directory) { throw "Expected an empty guest toolchain directory at $directory" }
}
$downloads = (New-Item -ItemType Directory -Path (Join-Path $env:RUNNER_TEMP 'downloads') -Force).FullName
$packages = (New-Item -ItemType Directory -Path (Join-Path $env:RUNNER_TEMP 'packages')).FullName
$jobs = [Math]::Clamp([Environment]::ProcessorCount, 1, 4).ToString()
$checks = [ordered]@{}
$env:CI = 'true'
$env:PATH = "$PSHOME;$env:PATH"

Write-QualificationPhase 'visual-studio' 'Install Visual Studio 2022 Build Tools'
$vsInstaller = Join-Path $downloads 'vs_buildtools.exe'
$vsDirectory = Join-Path "$env:SystemDrive\" 'BuildTools'
Invoke-WebRequest -Uri 'https://aka.ms/vs/17/release/vs_buildtools.exe' -OutFile $vsInstaller -TimeoutSec 300 -MaximumRetryCount 3
$signature = Get-AuthenticodeSignature -LiteralPath $vsInstaller
if ($signature.Status -ne 'Valid' -or
    $signature.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false) -cne 'Microsoft Corporation') {
    throw 'Microsoft Visual Studio Build Tools signature verification failed'
}
$vs = Start-Process -FilePath $vsInstaller -Wait -PassThru -ArgumentList @(
    '--wait', '--quiet', '--norestart', '--nocache', '--installPath', $vsDirectory,
    '--add', 'Microsoft.VisualStudio.Workload.VCTools',
    '--add', 'Microsoft.VisualStudio.Component.VC.Tools.x86.x64',
    '--add', 'Microsoft.VisualStudio.Component.Windows11SDK.26100',
    '--add', 'Microsoft.VisualStudio.Component.VC.CMake.Project'
)
if ($vs.ExitCode -notin 0, 3010) { throw "Visual Studio Build Tools installation exited with $($vs.ExitCode)" }
$vsCmake = Join-Path $vsDirectory 'Common7/IDE/CommonExtensions/Microsoft/CMake/CMake/bin/cmake.exe'
$vsCtest = Join-Path (Split-Path -Parent $vsCmake) 'ctest.exe'
Write-QualificationPhase 'portable-msvc-configure' 'Configure the portable MSVC build'
Invoke-Checked $vsCmake @('--version')
Invoke-Checked $vsCmake @('-S', 'cmake/portable', '-B', 'build-msvc', '-G', 'Visual Studio 17 2022', '-A', 'x64', "-DCMAKE_GENERATOR_INSTANCE=$vsDirectory")
Write-QualificationPhase 'portable-msvc-build' 'Compile the portable MSVC build'
Invoke-Checked $vsCmake @('--build', 'build-msvc', '--config', 'Release', '--parallel', $jobs)
Write-QualificationPhase 'portable-msvc-test' 'Test the portable MSVC build'
$msvcReport = Join-Path $evidence 'msvc.xml'
Invoke-Checked $vsCtest @('--test-dir', 'build-msvc', '-C', 'Release', '--output-on-failure', '--no-tests=error', '--output-junit', $msvcReport)
& "$PSScriptRoot/windows-ctest-report.ps1" -Path $msvcReport -Suite Portable
$checks.portable_msvc = 'success'

Write-QualificationPhase 'webadmin-node' 'Install the verified Node.js 24 runtime'
$media = Get-Content -LiteralPath "$PSScriptRoot/../windows-vm-downloads.json" -Raw | ConvertFrom-Json
$nodeMedia = $media.windows_server_2019.node
$nodeVersion = $nodeMedia.version
$nodeInstaller = 'C:\dc24h-tools\node.msi'
if ($nodeVersion -cnotmatch '^24\.[0-9]+\.[0-9]+$' -or $nodeMedia.sha256 -cnotmatch '^[a-f0-9]{64}$' -or
    (Get-FileHash -LiteralPath $nodeInstaller -Algorithm SHA256).Hash -ine $nodeMedia.sha256) {
    throw 'Unexpected Node.js installer version or SHA-256'
}
$nodeInstall = Start-Process -FilePath 'msiexec.exe' -Wait -PassThru -ArgumentList @('/i', $nodeInstaller, '/qn', '/norestart')
if ($nodeInstall.ExitCode -notin 0, 3010) { throw "Node.js installation exited with $($nodeInstall.ExitCode)" }
Remove-Item -LiteralPath $nodeInstaller -Force
$env:PATH = "$nodeDirectory;$env:PATH"
$node = Join-Path $nodeDirectory 'node.exe'
$npm = Join-Path $nodeDirectory 'npm.cmd'
$npx = Join-Path $nodeDirectory 'npx.cmd'
if ((Invoke-Checked $node @('--version')) -cne "v$nodeVersion") { throw 'Unexpected Node.js service runtime' }
Push-Location webadmin
try {
    Write-QualificationPhase 'webadmin-dependencies' 'Install the pinned WebAdmin dependencies'
    & "$PSScriptRoot/windows-webadmin-deps.ps1" -NodeCommand $node -NpmCommand $npm
    Write-QualificationPhase 'webadmin-build' 'Build the WebAdmin bundles'
    foreach ($script in 'build', 'build:windows', 'build:windows-stage4', 'build:public:ci', 'build:remote:ci',
        'build:remote:tools', 'build:windows-remote', 'build:enrollment:ci', 'build:stage4-init') {
        Invoke-Checked $npm @('run', $script)
    }
    $checks.web_build = 'success'
    Write-QualificationPhase 'webadmin-contracts' 'Run the WebAdmin contract tests'
    Invoke-Checked $node @('--import', 'tsx', '--test', 'tests/status.test.ts', 'tests/users.test.ts',
        'tests/transfer-status.test.ts', 'tests/windows-status.test.ts', 'tests/windows-stage4-transport.test.ts',
        'tests/configuration.test.ts', 'tests/roles.test.ts', 'tests/moderation.test.ts')
    $checks.web_contracts = 'success'
    Write-QualificationPhase 'webadmin-browser-setup' 'Install Chromium for WebAdmin testing'
    Invoke-Checked $npx @('playwright', 'install', 'chromium')
    Write-QualificationPhase 'webadmin-browser-test' 'Run the WebAdmin Chromium tests'
    Invoke-Checked $npx @('playwright', 'test', 'panel.spec.ts')
    $checks.web_browser = 'success'
} finally {
    Pop-Location
}

Write-QualificationPhase 'ucrt64-toolchain' 'Install the UCRT64 toolchain'
$msys = Join-Path $downloads 'msys2-base-x86_64-20261216.sfx.exe'
Get-VerifiedDownload 'https://github.com/msys2/msys2-installer/releases/download/2026-12-16/msys2-base-x86_64-20261216.sfx.exe' `
    $msys 'a05733f07e50a41649316ed7d850f50ecaf1750b2a1bfba3fd31f9d9dfe41024'
Invoke-Checked $msys @('-y', "-o$env:SystemDrive\")
Remove-Item -LiteralPath $msys
$bash = Join-Path $env:MSYS_ROOT 'usr/bin/bash.exe'
$env:MSYSTEM = 'UCRT64'
$env:CHERE_INVOKING = '1'
# An SSH session can already have a home directory, so the first-login setup may be skipped.
Invoke-Checked $bash @('-lc', 'pacman-key --init && pacman-key --populate msys2')
& $bash -lc 'pacman --noconfirm -Syuu'
# A core MSYS2 upgrade stops the first shell. A new shell must complete the sync.
Invoke-Checked $bash @('-lc', 'pacman --noconfirm -Syuu')
$msysPackages = @(
    'gcc', 'cmake', 'ninja', 'libgcrypt', 'libutf8proc', 'openssl', 'libmariadbclient',
    'nlohmann-json', 'curl', 'libmaxminddb', 'libarchive', 'zlib'
) | ForEach-Object { "mingw-w64-ucrt-x86_64-$_" }
Invoke-Checked $bash @('-lc', ('pacman --noconfirm -S --needed ' + ($msysPackages -join ' ')))
Invoke-Checked $bash @('-lc', 'pacman --noconfirm -Scc')

$runtime = Join-Path $env:MSYS_ROOT 'ucrt64/bin'
$env:PATH = "$runtime;$env:PATH"
Write-QualificationPhase 'ucrt64-configure' 'Configure the native Windows build'
Invoke-Checked cmake.exe @('--version')
Invoke-Checked g++.exe @('--version')
Invoke-Checked cmake.exe @('-S', '.', '-B', 'build-win', '-G', 'Ninja', '-DCMAKE_BUILD_TYPE=Release', '-DDC24H_ENABLE_DATABASE=ON')
Write-QualificationPhase 'ucrt64-build' 'Compile the native Windows build'
Invoke-Checked cmake.exe @('--build', 'build-win', '--parallel', $jobs)
Write-QualificationPhase 'ucrt64-test' 'Test the native Windows build'
$nativeReport = Join-Path $evidence 'native.xml'
Invoke-Checked ctest.exe @('--test-dir', 'build-win', '--output-on-failure', '--no-tests=error', '--output-junit', $nativeReport)
& "$PSScriptRoot/windows-ctest-report.ps1" -Path $nativeReport -Suite Native
$checks.native_db = 'success'
Write-QualificationPhase 'ucrt64-no-db' 'Compile the Windows build without database support'
Invoke-Checked cmake.exe @('-S', '.', '-B', 'build-no-db', '-G', 'Ninja', '-DCMAKE_BUILD_TYPE=Release', '-DDC24H_ENABLE_DATABASE=OFF')
Invoke-Checked cmake.exe @('--build', 'build-no-db', '--parallel', $jobs, '--target', 'dc24h', 'dc24h-service-controller', 'dc24h-maxmind')
$checks.native_no_db = 'success'

Write-QualificationPhase 'packages' 'Build and stage the candidate and Build 95 upgrade fixture'
Push-Location -LiteralPath (Join-Path $baseline 'webadmin')
try {
    & "$PSScriptRoot/windows-webadmin-deps.ps1" -NodeCommand $node -NpmCommand $npm
    foreach ($script in 'build', 'build:windows', 'build:windows-stage4', 'build:stage4:ui', 'build:windows-remote') {
        Invoke-Checked $npm @('run', $script)
    }
} finally {
    Pop-Location
}
Invoke-Checked cmake.exe @('-S', $baseline, '-B', 'build-win95', '-G', 'Ninja', '-DCMAKE_BUILD_TYPE=Release',
    '-DDC24H_ENABLE_DATABASE=ON', '-DBUILD_TESTING=OFF')
Invoke-Checked cmake.exe @('--build', 'build-win95', '--parallel', $jobs)

& ./packaging/windows/package.ps1 -Build 'build-win' -Runtime $runtime -Destination (Join-Path $packages 'db-on')
& ./packaging/windows/package.ps1 -Build 'build-no-db' -Runtime $runtime -Destination (Join-Path $packages 'db-off')

# Windows Server 2019 starts the upgrade test from the verified Build 95 payload.
# The published Build 95 profile and installer only cover Server 2022 and 2025.
$baselineProfilePath = Join-Path $baseline 'packaging/windows/profile.json'
$baselineProfile = Get-Content -Raw -LiteralPath $baselineProfilePath | ConvertFrom-Json -AsHashtable
if ($baselineProfile.version -cne '0.9.20-rc.2+build.95' -or '17763' -in $baselineProfile.builds) {
    throw 'Unexpected Build 95 installer profile'
}
$build95Package = Join-Path $packages 'build95'
& ./windows-build95/packaging/windows/package.ps1 -Build 'build-win95' -Runtime $runtime -Destination $build95Package
$build95Inventory = (Get-FileHash -LiteralPath "$build95Package/inventory.json" -Algorithm SHA256).Hash.ToLowerInvariant()
$checks.build95_package = 'success'

Write-QualificationPhase 'native' 'Qualify native SCM, ADC, ADCS, MariaDB and Windows WebAdmin profiles'
Invoke-Checked (Join-Path $PSHOME 'pwsh.exe') @('-NoProfile', '-NonInteractive', '-File', "$PSScriptRoot/windows-native.ps1",
    '-StagedPackages', $packages, '-QualifyLocalWebAdmin', '-QualifyStage4Maintenance', '-QualifyRemoteWebAdmin')
$checks.windows_native = 'success'

Write-QualificationPhase 'evidence' 'Record Windows Server 2019 qualification evidence'
$package = Join-Path $evidence 'dc24h-windows-x64.zip'
Copy-Item -LiteralPath (Join-Path $packages 'db-on.zip') -Destination $package
[ordered]@{
    schema = 1
    source_sha = $SourceSha
    run_id = $RunId
    run_attempt = $RunAttempt
    caption = $os.Caption
    build = $os.BuildNumber
    product_type = $os.ProductType
    architecture = $architecture
    build95_sha = $baselineSha
    build95_fixture_guest_build = '17763'
    build95_fixture = 'verified-payload-seed'
    build95_inventory_sha256 = $build95Inventory
    package_sha256 = (Get-FileHash -LiteralPath $package -Algorithm SHA256).Hash.ToLowerInvariant()
    checks = $checks
} | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $evidence 'guest.json') -Encoding utf8NoBOM
exit 0
