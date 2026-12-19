<#
  win-provision.ps1 - Windows-Gast fuers kvr-Fuzzing vorbereiten.

  NUR fuers isolierte Testlabor. Aktiviert Test-Signing (laedt unsignierte
  Treiber wie HEVD) und oeffnet SSH - niemals auf einem produktiven Host.

  Wird von der unbeaufsichtigten Installation (autounattend-win10.xml) beim
  Erststart aufgerufen; laesst sich zum Debuggen auch von Hand in einer
  Admin-PowerShell ausfuehren. Erwartet den oeffentlichen SSH-Schluessel als
  Parameter (Inhalt von ~/.ssh/kvr_vm.pub).
#>
param(
    [string]$PubKey = "REPLACE_WITH_KVR_VM_PUBKEY"
)
$ErrorActionPreference = "Stop"

# 1) OpenSSH Server installieren + automatisch starten.
Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0
Set-Service -Name sshd -StartupType Automatic
Start-Service sshd

# 2) Default-Shell von OpenSSH auf PowerShell setzen, damit die vom Orchestrator
#    geschickten Kommandos (winprov.py) als PowerShell laufen, nicht als cmd.
New-Item -Path "HKLM:\SOFTWARE\OpenSSH" -Force | Out-Null
New-ItemProperty -Path "HKLM:\SOFTWARE\OpenSSH" -Name DefaultShell `
    -Value "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" `
    -PropertyType String -Force | Out-Null

# 3) Oeffentlichen Schluessel hinterlegen. Fuer Admin-Konten nutzt Windows-OpenSSH
#    C:\ProgramData\ssh\administrators_authorized_keys (mit strengen ACLs).
$akf = "C:\ProgramData\ssh\administrators_authorized_keys"
Set-Content -Path $akf -Value $PubKey -Encoding ascii
icacls $akf /inheritance:r | Out-Null
icacls $akf /grant "Administrators:F" "SYSTEM:F" | Out-Null

# 4) Test-Signing an -> unsignierte Kernel-Treiber (HEVD) duerfen laden.
bcdedit /set testsigning on | Out-Null

# 5) Bugcheck-Verhalten: kleines Memory-Dump + automatischer Neustart, damit der
#    Orchestrator nach einem BSOD die VM wiederfindet und die Minidumps holt.
wmic recoveros set DebugInfoType = 3 | Out-Null          # 3 = Small memory dump
wmic recoveros set AutoReboot = True | Out-Null
New-Item -ItemType Directory -Force -Path "C:\Windows\Minidump" | Out-Null

# 5b) Kernel-Debug-Ausgabe auf COM1, damit der Bugcheck-Text zusaetzlich auf der
#     seriellen Konsole landet (Orchestrator liest sie per _harvest_serial_crashes
#     -> extract_bugchecks). Der Minidump bleibt der verlaessliche Primaer-Pfad;
#     sollte der Boot mit aktivem Debug haengen, diese zwei Zeilen entfernen.
bcdedit /dbgsettings serial debugport:1 baudrate:115200 | Out-Null
bcdedit /set debug on | Out-Null

# 6) Python 3 (fuer das kvr-venv im Gast) still installieren.
$py = "python-3.12.7-amd64.exe"
$url = "https://www.python.org/ftp/python/3.12.7/$py"
$dst = "$env:TEMP\$py"
Invoke-WebRequest -Uri $url -OutFile $dst
Start-Process -FilePath $dst -ArgumentList `
    "/quiet", "InstallAllUsers=1", "PrependPath=1", "Include_test=0" -Wait

# 7) Firewall: eingehendes SSH erlauben (NAT-Portweiterleitung trifft sonst zu).
New-NetFirewallRule -Name sshd -DisplayName "OpenSSH Server (sshd)" `
    -Enabled True -Direction Inbound -Protocol TCP -Action Allow `
    -LocalPort 22 -ErrorAction SilentlyContinue | Out-Null

Write-Host "kvr-Windows-Provisionierung abgeschlossen. Neustart empfohlen (Test-Signing)."
