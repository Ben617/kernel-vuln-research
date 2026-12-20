#requires -Version 5
<#
.SYNOPSIS
  Baut das kvr-Coverage-Harness (harness.c -> harness.exe) mit MSVC (cl.exe).

.DESCRIPTION
  User-Mode-Harness fuer WinAFL/DynamoRIO-drcov: ein DeviceIoControl pro
  Eingabedatei gegen den Zieltreiber. NUR in der isolierten Wegwerf-Lab-VM
  bauen/laufen lassen (gegen den absichtlich verwundbaren Treiber), nie auf
  einem produktiven oder dem Host-System.

  Findet die VS-Build-Tools (C++) wie setup-hevd-win.ps1 ueber vswhere an fester
  Stelle, importiert die vcvars-Umgebung und ruft cl.exe auf.

  Geraet und CTL_CODE sind zur Laufzeit ueber die Umgebung einstellbar
  (HARNESS_DEVICE, HARNESS_IOCTL), ohne neu zu bauen; -Ioctl/-OutLen koennen
  alternativ fest einkompiliert werden.

.EXAMPLE
  .\build-winafl-harness.ps1
  # harness.exe mit HEVD-Defaults (\\.\HackSysExtremeVulnerableDriver, 0x222003)

.EXAMPLE
  .\build-winafl-harness.ps1 -Ioctl 0x22200B -Out C:\cur\harness.exe
#>
[CmdletBinding()]
param(
    [string]$Source = (Join-Path $PSScriptRoot 'harness.c'),
    [string]$Out    = (Join-Path (Get-Location).Path 'harness.exe'),
    [string]$Ioctl  = '',   # optional fest einkompilieren, z.B. 0x222003
    [int]$OutLen    = 0,     # optional, sonst Default 512 im Harness
    [ValidateSet('x64', 'x86')]
    [string]$Arch   = 'x64'
)
$ErrorActionPreference = 'Stop'

if (-not (Test-Path $Source)) { throw "Quelle nicht gefunden: $Source" }

# 1) VS-Instanz mit C++-Tools finden. vswhere liegt an fester Stelle.
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (-not (Test-Path $vswhere)) {
    throw "vswhere nicht gefunden - VS Build Tools (C++-Workload) in die VM installieren."
}
$install = & $vswhere -products * -latest `
    -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
    -property installationPath
if (-not $install) { throw "Keine VS-Instanz mit C++-Tools gefunden (Workload fehlt?)." }

$vcvars = Join-Path $install 'VC\Auxiliary\Build\vcvarsall.bat'
if (-not (Test-Path $vcvars)) { throw "vcvarsall.bat nicht gefunden unter $install." }

# 2) vcvars-Umgebung (INCLUDE/LIB/PATH) in diese Session uebernehmen.
& cmd /c "`"$vcvars`" $Arch && set" | ForEach-Object {
    if ($_ -match '^([^=]+)=(.*)$') { Set-Item -Path "Env:$($matches[1])" -Value $matches[2] }
}
if (-not (Get-Command cl.exe -ErrorAction SilentlyContinue)) {
    throw "cl.exe nach vcvars nicht im PATH - C++-Workload fehlt?"
}

# 3) Compile-Flags. _CRT_SECURE_NO_WARNINGS: fopen/getenv/strtoul sind hier ok.
$clArgs = @('/nologo', '/W3', '/O2', '/D_CRT_SECURE_NO_WARNINGS')
if ($Ioctl)        { $clArgs += "/DHARNESS_IOCTL=$Ioctl" }
if ($OutLen -gt 0) { $clArgs += "/DHARNESS_OUTLEN=$OutLen" }
$clArgs += @($Source, "/Fe:$Out")

Write-Host "cl.exe $($clArgs -join ' ')"
& cl.exe @clArgs
if ($LASTEXITCODE -ne 0) { throw "cl.exe schlug fehl (Exit $LASTEXITCODE)." }

Write-Host ""
Write-Host "Gebaut: $Out"
Write-Host ""
Write-Host "Zieltreiber/CTL_CODE zur Laufzeit (ohne Neubau):"
Write-Host '  $env:HARNESS_DEVICE = ''\\.\HackSysExtremeVulnerableDriver'''
Write-Host '  $env:HARNESS_IOCTL  = ''0x222003'''
Write-Host ""
Write-Host "Pro-Testfall-Coverage (DynamoRIO drcov):"
Write-Host "  drrun.exe -t drcov -logdir C:\cov -- `"$Out`" C:\cur\input.bin"
Write-Host "Dann in der kvr-Config: coverage_backend=winafl, coverage_dir=C:/cov,"
Write-Host "coverage_module=<treiber>.sys  (siehe winafl-harness.md)."
