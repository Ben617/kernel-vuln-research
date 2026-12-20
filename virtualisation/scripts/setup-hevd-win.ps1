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
    # HEVD-Solution-Konfigurationen sind "Release/Debug Vulnerable|Secure".
    # Fuers Fuzzing die VERWUNDBARE Variante bauen ("Secure" ist die gepatchte).
    [string]$Config = "Release Vulnerable",
    [string]$Platform = "x64",
    [string]$ServiceName = "HEVD",
    # Driver Verifier /standard auf HEVD.sys scharf schalten (Special Pool &c.).
    # Verifier armt erst NACH einem Reboot; mit -Verifier wird HEVD daher auf
    # Auto-Start gesetzt (laedt beim naechsten Boot unter Verifier) statt sofort
    # gestartet. Den Reboot loest der Orchestrator aus (--driver-verifier).
    [switch]$Verifier
)
$ErrorActionPreference = "Stop"
# Fortschrittsbalken aus: in einer nicht-interaktiven Sitzung (SSH/Orchestrator)
# wirft Invoke-WebRequest/Expand-Archive sonst "Access is denied ... console
# output buffer".
$ProgressPreference = "SilentlyContinue"

# 1) Quelle holen (einmalig) als ZIP von GitHub - kein git im Gast noetig.
#    Untrusted-Code, der NUR in dieser Wegwerf-VM gebaut und geladen wird -
#    genau der vorgesehene Zweck.
if (-not (Test-Path $Src)) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $zip = Join-Path $env:TEMP "hevd.zip"
    Invoke-WebRequest `
        "https://github.com/hacksysteam/HackSysExtremeVulnerableDriver/archive/refs/heads/master.zip" `
        -OutFile $zip -UseBasicParsing
    $tmp = Join-Path $env:TEMP "hevd-extract"
    Remove-Item $tmp -Recurse -Force -ErrorAction Ignore
    Expand-Archive $zip -DestinationPath $tmp -Force
    $root = Get-ChildItem $tmp -Directory | Select-Object -First 1
    if (-not $root) { throw "HEVD-ZIP: kein Wurzelverzeichnis nach dem Entpacken." }
    Move-Item $root.FullName $Src
}

# 2) Visual-Studio-/WDK-Umgebung finden (msbuild). vswhere liegt an fester Stelle.
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (-not (Test-Path $vswhere)) {
    throw "vswhere nicht gefunden - VS Build Tools + WDK ins Golden Image installieren."
}
# -products *: vswhere listet die BuildTools-Instanz sonst NICHT (Default sind nur
# Community/Pro/Enterprise) -> auf einem reinen BuildTools-Image faende es nichts.
$msbuild = & $vswhere -products * -latest -requires Microsoft.Component.MSBuild `
    -find "MSBuild\**\Bin\MSBuild.exe" | Select-Object -First 1
if (-not $msbuild) {
    # Fallback: BuildTools-Instanz direkt suchen.
    $msbuild = Get-ChildItem "${env:ProgramFiles(x86)}\Microsoft Visual Studio\2022" `
        -Recurse -Filter MSBuild.exe -ErrorAction Ignore |
        Where-Object { $_.FullName -match "\\Bin\\MSBuild\.exe$" } |
        Select-Object -First 1 -ExpandProperty FullName
}
if (-not $msbuild) { throw "MSBuild nicht gefunden (VS Build Tools fehlen?)." }

# 3) HEVD.sys bauen. Das Repo hat eine VS-Solution unter Driver/HEVD/Windows.
$sln = Get-ChildItem -Path (Join-Path $Src "Driver") -Recurse -Filter "*.sln" `
    | Where-Object { $_.FullName -match "Windows" } | Select-Object -First 1
if (-not $sln) { throw "Keine Windows-HEVD-Solution (*.sln) gefunden." }

# WDK-Zielversion festlegen: die km-Treiber-Header (ntddk.h) und die WDK-Build-Props
# muessen zur SELBEN Kit-Version gehoeren. Ein neuerer, aber unvollstaendiger
# SDK-Include-Ordner (nur ucrt/shared, ohne km) wuerde sonst gewaehlt -> ntddk.h
# fehlt. Nimm die hoechste Version, die unter Kits\10\build\<ver>\<Platform>\
# WindowsKernelModeDriver die Treiber-Build-Props UND km\ntddk.h hat.
$kits = "${env:ProgramFiles(x86)}\Windows Kits\10"
$wdkVer = Get-ChildItem (Join-Path $kits "build") -Directory -ErrorAction Ignore |
    Where-Object {
        (Test-Path (Join-Path $_.FullName "$Platform\WindowsKernelModeDriver")) -and
        (Test-Path (Join-Path $kits "Include\$($_.Name)\km\ntddk.h"))
    } | Sort-Object Name -Descending | Select-Object -First 1 -ExpandProperty Name
if (-not $wdkVer) { throw "Keine vollstaendige WDK-Version (build-Props + km\ntddk.h) gefunden." }

# SpectreMitigation=false: HEVDs Projekt verlangt sonst die Spectre-gemilderten
# VC-Libs (eigene VS-Komponente). Fuer eine Wegwerf-Labor-VM irrelevant -> aus,
# statt einen weiteren GB-Download ins Image zu holen.
# TargetVersion=Windows10: HEVD deklariert Windows7 als Minimal-OS, das die
# moderne WDK (22621) nicht mehr unterstuetzt ("'Windows7' is not a supported OS
# Version"). Fuer das Win10-Labor auf Windows10 heben.
# Warnungen-als-Fehler (/WX) abschalten: HEVDs absichtlich verwundbarer Code loest
# mit dem neueren MSVC (/W4) Warnungen aus. /WX kommt aus den WDK-Treiber-Defaults
# (nicht aus HEVD), weshalb ein globales /p:TreatWarningAsError NICHT greift. Statt
# dessen per ForceImportAfterCppTargets eine ItemDefinition nachladen, die das
# ClCompile-/WX ueberschreibt. Wir wollen den verwundbaren Treiber, nicht sauberen
# Code.
$noWx = Join-Path $env:TEMP "kvr-no-wx.props"
@'
<Project>
  <ItemDefinitionGroup>
    <ClCompile>
      <TreatWarningAsError>false</TreatWarningAsError>
    </ClCompile>
  </ItemDefinitionGroup>
</Project>
'@ | Set-Content -Path $noWx -Encoding ASCII

# SignMode=Off: HEVDs Projekt hat einen Post-Build-TestSign-Schritt, der eine
# mitgelieferte HEVD.pfx erwartet (die es nicht gibt) und bei Fehlschlag die eben
# gebaute HEVD.sys wieder LOESCHT. Wir signieren weiter unten selbst (eigenes
# Test-Zertifikat) -> das build-interne Signieren abschalten.
& $msbuild $sln.FullName "/p:Configuration=$Config" "/p:Platform=$Platform" `
    "/p:WindowsTargetPlatformVersion=$wdkVer" /p:TargetVersion=Windows10 `
    /p:SpectreMitigation=false "/p:ForceImportAfterCppTargets=$noWx" `
    /p:SignMode=Off /m
if ($LASTEXITCODE -ne 0) { throw "msbuild schlug fehl (Exit $LASTEXITCODE)." }

$sys = Get-ChildItem -Path $Src -Recurse -Filter "HEVD.sys" `
    | Where-Object { $_.FullName -match "$Platform" } | Select-Object -First 1
if (-not $sys) { throw "HEVD.sys nach dem Build nicht gefunden." }
$sysPath = $sys.FullName

# 4) Test-Zertifikat erzeugen und HEVD.sys signieren (Test-Signing ist an).
# Idempotent: vorhandenes Zertifikat wiederverwenden, sonst sammeln sich bei
# Re-Runs mehrere gleichnamige Zertifikate an (signtool /n waere dann mehrdeutig).
$cert = Get-ChildItem "Cert:\LocalMachine\My" |
    Where-Object { $_.Subject -eq "CN=kvr-HEVD-Test" } | Select-Object -First 1
if (-not $cert) {
    $cert = New-SelfSignedCertificate -Subject "CN=kvr-HEVD-Test" `
        -Type CodeSigningCert -CertStoreLocation "Cert:\LocalMachine\My" `
        -KeyUsage DigitalSignature -KeyExportPolicy Exportable
}
# In Trusted Root + Trusted Publisher legen, damit der Kernel das Signaturzert traut.
foreach ($store in @("Root", "TrustedPublisher")) {
    $s = New-Object System.Security.Cryptography.X509Certificates.X509Store($store, "LocalMachine")
    $s.Open("ReadWrite")
    if (-not ($s.Certificates | Where-Object { $_.Thumbprint -eq $cert.Thumbprint })) {
        $s.Add($cert)
    }
    $s.Close()
}
$signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin" -Recurse `
    -Filter signtool.exe | Where-Object { $_.FullName -match "x64" } | Select-Object -First 1
if (-not $signtool) { throw "signtool.exe (WDK/SDK) nicht gefunden." }
# Auswahl per Thumbprint (/sha1) statt /n: der Name-Substring-Abgleich von
# signtool ist mehrdeutig (CN= vs. reiner CN); der Thumbprint ist eindeutig.
# /sm: Maschinen-Store (LocalMachine\My) statt CurrentUser durchsuchen.
& $signtool.FullName sign /v /sm /s My /sha1 $cert.Thumbprint /fd SHA256 $sysPath
if ($LASTEXITCODE -ne 0) { throw "signtool schlug fehl (Exit $LASTEXITCODE)." }

# 5) Als Kernel-Dienst anlegen (ersetzt einen alten Dienst).
# Ohne Verifier: demand-Start + sofort laden (bisheriges Verhalten).
# Mit Verifier: auto-Start, NICHT jetzt starten - Driver Verifier armt erst nach
# einem Reboot; HEVD laedt dann beim Boot unter Verifier. Sofort zu starten wuerde
# HEVD ohne Verifier laden und der Reboot setzt es ohnehin zurueck.
$startMode = if ($Verifier) { "auto" } else { "demand" }
sc.exe stop $ServiceName | Out-Null
sc.exe delete $ServiceName | Out-Null
sc.exe create $ServiceName type= kernel start= $startMode binPath= $sysPath
if ($LASTEXITCODE -ne 0) { throw "sc create $ServiceName schlug fehl (Exit $LASTEXITCODE)." }

if ($Verifier) {
    # Driver Verifier /standard: Special Pool, Force IRQL, Pool Tracking, I/O-
    # Pruefung u.a. - faengt z.B. Pool-Overflows sofort als Bugcheck. Persistent
    # (Registry), wird beim naechsten Boot scharf. Nur im Labor gegen das
    # absichtlich verwundbare HEVD.
    verifier.exe /standard /driver HEVD.sys | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "verifier /standard schlug fehl (Exit $LASTEXITCODE)."
    }
    Write-Host "Driver Verifier /standard fuer HEVD.sys scharf (Special Pool &c.)."
    Write-Host "HEVD auf Auto-Start gesetzt; laedt nach dem Reboot unter Verifier."
    Write-Host "REBOOT noetig, damit Verifier armt (uebernimmt der Orchestrator)."
} else {
    sc.exe start $ServiceName
    if ($LASTEXITCODE -ne 0) {
        throw "sc start $ServiceName schlug fehl (Exit $LASTEXITCODE) - Test-Signing aktiv? bcdedit pruefen."
    }
    Write-Host "HEVD geladen. Device: \\.\HackSysExtremeVulnerableDriver"
}
Write-Host "kvr target.windows.driver_symlink = \\.\HackSysExtremeVulnerableDriver"
