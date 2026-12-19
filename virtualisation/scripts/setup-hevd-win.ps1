<#
  setup-hevd-win.ps1 - HackSys Extreme Vulnerable Driver (HEVD) im Windows-Gast
  mit dem WDK bauen, test-signieren und als Kernel-Treiber laden.

  Gegenstueck zu setup-hevd-linux.sh. Wird per --driver-setup im Gast
  ausgefuehrt (winprov.driver_setup_cmd -> PowerShell), bevor kvr startet.

  ⚠️ NUR in einer isolierten Wegwerf-VM. HEVD ist ABSICHTLICH verwundbar; ein
     fehlerhafter ioctl bringt die ganze Maschine zum Bugcheck (BSOD). Niemals
     auf einem produktiven Host oder gar dem Host-Kernel laden.

  Voraussetzungen im Golden Image (einmalig, nicht von diesem Skript erfuellt):
    - Visual Studio Build Tools (C++) + WDK (passend zur VS-Version), sodass
      'msbuild' und die WDK-Targets vorhanden sind.
    - Test-Signing aktiv (win-provision.ps1: bcdedit /set testsigning on) - sonst
      laedt der selbst-signierte Treiber nicht.
  Diese zwei Punkte sind der grosse, langsame Teil (GB-Downloads) und gehoeren
  in den Image-Bau, nicht in jeden Lauf.

  Device nach erfolgreichem Laden: \\.\HackSysExtremeVulnerableDriver
#>
param(
    [string]$Src = "C:\HEVD",
    [string]$Config = "Release",
    [string]$Platform = "x64",
    [string]$ServiceName = "HEVD"
)
$ErrorActionPreference = "Stop"

# 1) Quelle holen (einmalig). Untrusted-Code, der NUR in dieser Wegwerf-VM
#    gebaut und geladen wird - genau der vorgesehene Zweck.
if (-not (Test-Path $Src)) {
    git clone --depth 1 `
        https://github.com/hacksysteam/HackSysExtremeVulnerableDriver.git $Src
}

# 2) Visual-Studio-/WDK-Umgebung finden (msbuild). vswhere liegt an fester Stelle.
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (-not (Test-Path $vswhere)) {
    throw "vswhere nicht gefunden - VS Build Tools + WDK ins Golden Image installieren."
}
$msbuild = & $vswhere -latest -requires Microsoft.Component.MSBuild `
    -find "MSBuild\**\Bin\MSBuild.exe" | Select-Object -First 1
if (-not $msbuild) { throw "MSBuild nicht gefunden (VS Build Tools fehlen?)." }

# 3) HEVD.sys bauen. Das Repo hat eine VS-Solution unter Driver/HEVD/Windows.
$sln = Get-ChildItem -Path (Join-Path $Src "Driver") -Recurse -Filter "*.sln" `
    | Where-Object { $_.FullName -match "Windows" } | Select-Object -First 1
if (-not $sln) { throw "Keine Windows-HEVD-Solution (*.sln) gefunden." }
& $msbuild $sln.FullName "/p:Configuration=$Config" "/p:Platform=$Platform" /m
if ($LASTEXITCODE -ne 0) { throw "msbuild schlug fehl (Exit $LASTEXITCODE)." }

$sys = Get-ChildItem -Path $Src -Recurse -Filter "HEVD.sys" `
    | Where-Object { $_.FullName -match "$Platform" } | Select-Object -First 1
if (-not $sys) { throw "HEVD.sys nach dem Build nicht gefunden." }
$sysPath = $sys.FullName

# 4) Test-Zertifikat erzeugen und HEVD.sys signieren (Test-Signing ist an).
$cert = New-SelfSignedCertificate -Subject "CN=kvr-HEVD-Test" `
    -Type CodeSigningCert -CertStoreLocation "Cert:\LocalMachine\My" `
    -KeyUsage DigitalSignature -KeyExportPolicy Exportable
# In Trusted Root + Trusted Publisher legen, damit der Kernel das Signaturzert traut.
foreach ($store in @("Root", "TrustedPublisher")) {
    $dst = New-Object System.Security.Cryptography.X509Certificates.X509Store($store, "LocalMachine")
    $dst.Open("ReadWrite"); $dst.Add($cert); $dst.Close()
}
$signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin" -Recurse `
    -Filter signtool.exe | Where-Object { $_.FullName -match "x64" } | Select-Object -First 1
if (-not $signtool) { throw "signtool.exe (WDK/SDK) nicht gefunden." }
& $signtool.FullName sign /v /s My /n "CN=kvr-HEVD-Test" /fd SHA256 $sysPath
if ($LASTEXITCODE -ne 0) { throw "signtool schlug fehl (Exit $LASTEXITCODE)." }

# 5) Als Kernel-Dienst anlegen und starten (ersetzt einen alten Dienst).
sc.exe stop $ServiceName | Out-Null
sc.exe delete $ServiceName | Out-Null
sc.exe create $ServiceName type= kernel start= demand binPath= $sysPath
sc.exe start $ServiceName
if ($LASTEXITCODE -ne 0) {
    throw "sc start $ServiceName schlug fehl (Exit $LASTEXITCODE) - Test-Signing aktiv? bcdedit pruefen."
}

Write-Host "HEVD geladen. Device: \\.\HackSysExtremeVulnerableDriver"
Write-Host "kvr target.windows.driver_symlink = \\.\HackSysExtremeVulnerableDriver"
