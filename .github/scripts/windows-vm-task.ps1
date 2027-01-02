#requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string]$SourceSha,
    [Parameter(Mandatory)][ValidatePattern('^[1-9][0-9]*$')][string]$RunId,
    [Parameter(Mandatory)][ValidatePattern('^[1-9][0-9]*$')][string]$RunAttempt,
    [switch]$Worker
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$taskName = "dc24h-ci-$RunId-$RunAttempt-$SourceSha"
$state = Join-Path "$env:SystemDrive\" $taskName
$started = Join-Path $state 'started'
$completed = Join-Path $state 'exit-code'
$progress = Join-Path $state 'phase'
$pwsh = Join-Path $PSHOME 'pwsh.exe'
$arguments = "-SourceSha '$SourceSha' -RunId '$RunId' -RunAttempt '$RunAttempt'"

function Encode-Command([string]$Command) {
    [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Command))
}

if ($Worker) {
    # Task Scheduler owns the process lifetime. The marker is created before
    # any setup and survives failures, so reconnects cannot launch it twice.
    if ([IO.File]::Exists($started)) { return }
    [IO.File]::Open($started, 'CreateNew', 'Write', 'None').Dispose()
    $code = 1
    try {
        $env:PATH = 'C:\dc24h-tools\git\cmd;' + $env:PATH
        $command = "`$ErrorActionPreference = 'Stop'; `$LASTEXITCODE = 0; & '$PSScriptRoot\windows-vm-guest.ps1' $arguments " +
            "-EvidenceDirectory 'C:\dc24h-evidence' -ProgressFile '$progress'; exit `$LASTEXITCODE"
        $encoded = Encode-Command $command
        $child = Start-Process -FilePath $pwsh -WindowStyle Hidden -Wait -PassThru `
            -ArgumentList '-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $encoded `
            -RedirectStandardOutput (Join-Path $state 'stdout.log') -RedirectStandardError (Join-Path $state 'stderr.log')
        try { $code = $child.ExitCode } finally { $child.Dispose() }
    } finally {
        [IO.File]::WriteAllText("$completed.tmp", [string]$code)
        [IO.File]::Move("$completed.tmp", $completed)
    }
    exit $code
}

$null = New-Item -ItemType Directory -Path $state -Force
$task = Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue
if (!$task) {
    $command = "`$ErrorActionPreference = 'Stop'; & '$PSCommandPath' $arguments -Worker"
    $encoded = Encode-Command $command
    $action = New-ScheduledTaskAction -Execute $pwsh `
        -Argument "-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand $encoded"
    # Windows Setup leaves the disposable Administrator signed in. Run under
    # that same elevated profile so setup and tests see the existing checkout.
    $administrator = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $principal = New-ScheduledTaskPrincipal -UserId $administrator -LogonType Interactive -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 2)
    $task = Register-ScheduledTask -TaskName $taskName -TaskPath '\' -Action $action -Principal $principal -Settings $settings
}

$phase = 'dispatch'
if ([IO.File]::Exists($progress)) {
    $sharing = [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete
    $reader = [IO.StreamReader]::new([IO.File]::Open($progress, 'Open', 'Read', $sharing))
    try { $phase = $reader.ReadToEnd() } finally { $reader.Dispose() }
    if ($phase -cnotmatch '^(visual-studio|portable-msvc-(configure|build|test)|webadmin-(node|dependencies|build|contracts|browser-setup|browser-test)|ucrt64-(toolchain|configure|build|test|no-db)|packages|native|evidence)$') {
        throw 'Invalid guest qualification progress'
    }
}

$live = 'Running', 'Queued'
if (![IO.File]::Exists($started) -and $task.State -notin $live) {
    Start-ScheduledTask -TaskName $taskName -TaskPath '\'
}
if ([IO.File]::Exists($started)) {
    $task = Get-ScheduledTask -TaskName $taskName -TaskPath '\'
    if ([IO.File]::Exists($completed)) {
        $code = [IO.File]::ReadAllText($completed)
        if ($code -cnotmatch '^-?[0-9]{1,10}$') { throw 'Invalid guest qualification exit code' }
        Write-Output "done $code $phase"
        return
    }
    if ($task.State -notin $live) {
        Write-Output "stopped $phase"
        return
    }
}
Write-Output "running $phase"
