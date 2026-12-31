#requires -Version 7.4
[CmdletBinding()]
param(
    [string]$NodeCommand = 'node.exe',
    [string]$NpmCommand = 'npm.cmd'
)

$ErrorActionPreference = 'Stop'
# Inspect native exit codes explicitly so a failed import reaches the retry.
$PSNativeCommandUseErrorActionPreference = $false

for ($attempt = 1; $attempt -le 2; ++$attempt) {
    & $NpmCommand ci --include=optional --no-audit --no-fund
    if ($LASTEXITCODE -ne 0) { throw "WebAdmin npm ci failed with exit code $LASTEXITCODE" }

    # Import Vite from the current checkout to load its actual Rolldown binding.
    & $NodeCommand --input-type=module --eval "await import('vite')"
    if ($LASTEXITCODE -eq 0) { return }
    if ($attempt -eq 2) { throw 'Vite failed to load after a clean dependency reinstall' }
    Write-Warning 'Vite failed to load. Reinstalling from the same package lock once.'
}
