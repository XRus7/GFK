#requires -Version 5.1
<#
.SYNOPSIS
    One-click GitHub hosts repair for Windows (auto-elevates via UAC).

.DESCRIPTION
    Runs run_all.py (diagnose -> fix hosts -> verify). When the current
    PowerShell window is not elevated, the script re-launches itself with
    "RunAs" so the hosts file can be written. All files are located relative
    to this script, so the kit works from any directory.

.PARAMETER DryRun
    Preview the hosts changes without writing. No elevation is required.

.PARAMETER NoElevate
    Do not request UAC. Useful for diagnostics or scripted environments.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\refresh_hosts.ps1
#>
[CmdletBinding()]
param(
    [switch]$DryRun,
    [switch]$NoElevate,
    [int]$Rounds = 3,
    [double]$Interval = 2.0,
    [double]$Timeout = 8.0,
    [switch]$SkipDiagnose,
    [switch]$SkipFix,
    [switch]$SkipVerify
)

$ErrorActionPreference = "Stop"

function ConvertTo-QuotedArgument {
    param([string]$Value)
    if ($Value -match '[\s"]') {
        return '"' + ($Value -replace '"', '\"') + '"'
    }
    return $Value
}

$scriptDir = $PSScriptRoot
if (-not $scriptDir) {
    $scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
}
$scriptPath = Join-Path $scriptDir "refresh_hosts.ps1"

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
$isAdmin = $principal.IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)

if (-not $isAdmin -and -not $NoElevate -and -not $DryRun) {
    Write-Host "[INFO] Not elevated. Requesting administrator privileges via UAC..."
    $arguments = @(
        "-NoProfile",
        "-ExecutionPolicy", "Bypass",
        "-File", (ConvertTo-QuotedArgument $scriptPath)
    )
    if ($SkipDiagnose) { $arguments += "-SkipDiagnose" }
    if ($SkipFix) { $arguments += "-SkipFix" }
    if ($SkipVerify) { $arguments += "-SkipVerify" }
    $arguments += @(
        "-Rounds", [string]$Rounds,
        "-Interval", [string]$Interval,
        "-Timeout", [string]$Timeout
    )

    try {
        $powershellExe = Join-Path $PSHOME "powershell.exe"
        if (-not (Test-Path -LiteralPath $powershellExe -PathType Leaf)) {
            $powershellExe = "powershell.exe"
        }
        $process = Start-Process -FilePath $powershellExe `
            -ArgumentList $arguments -Verb RunAs -Wait -PassThru
        if ($null -ne $process -and $null -ne $process.ExitCode) {
            exit $process.ExitCode
        }
        exit 0
    }
    catch {
        Write-Host "[ERROR] Elevation was cancelled or the elevated window failed to start: $($_.Exception.Message)"
        Write-Host "        Open PowerShell as Administrator and run:"
        Write-Host "        powershell -NoProfile -ExecutionPolicy Bypass -File `"$scriptPath`" -NoElevate"
        exit 1
    }
}

$runAll = Join-Path $scriptDir "run_all.py"
if (-not (Test-Path -LiteralPath $runAll -PathType Leaf)) {
    Write-Host "[ERROR] run_all.py not found: $runAll"
    Write-Host "        Make sure the github_fix_kit directory is complete."
    exit 1
}

$pythonExe = $null
$pythonPrefix = @()
$pyLauncher = Get-Command "py.exe" -ErrorAction SilentlyContinue
if ($null -ne $pyLauncher) {
    $pythonExe = $pyLauncher.Source
    $pythonPrefix = @("-3")
}
else {
    $python = Get-Command "python.exe" -ErrorAction SilentlyContinue
    if ($null -ne $python) {
        $pythonExe = $python.Source
    }
    else {
        $python3 = Get-Command "python3.exe" -ErrorAction SilentlyContinue
        if ($null -ne $python3) {
            $pythonExe = $python3.Source
        }
    }
}
if (-not $pythonExe) {
    Write-Host "[ERROR] Python 3 not found. Install Python 3 and make sure py, python, or python3 is on PATH."
    exit 1
}

$runArgs = @()
if ($DryRun) { $runArgs += "--dry-run" }
if ($SkipDiagnose) { $runArgs += "--skip-diagnose" }
if ($SkipFix) { $runArgs += "--skip-fix" }
if ($SkipVerify) { $runArgs += "--skip-verify" }
$runArgs += @(
    "--rounds", [string]$Rounds,
    "--interval", [string]$Interval,
    "--timeout", [string]$Timeout
)

Write-Host "[INFO] Python: $pythonExe $($pythonPrefix -join ' ')"
Write-Host "[INFO] Toolkit: $scriptDir"
Write-Host ""

try {
    & $pythonExe @pythonPrefix $runAll @runArgs
    $code = $LASTEXITCODE
    if ($null -eq $code) { $code = 0 }
    exit $code
}
catch {
    Write-Host "[ERROR] Failed while running run_all.py: $($_.Exception.Message)"
    exit 1
}
