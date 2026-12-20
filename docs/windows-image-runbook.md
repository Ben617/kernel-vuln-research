# Windows-Golden-Image bauen + W1/W2 durchspielen

> ⚠️ Nur im isolierten Testlabor. Das Image aktiviert Test-Signing, oeffnet SSH
> und laedt am Ende einen absichtlich verwundbaren Treiber (HEVD). Niemals auf
> einem produktiven Rechner.

Was der Code schon kann (W1/W2 gemergt): den Windows-Gast ansteuern, HEVD mit dem
WDK bauen/laden, Bugchecks per Minidump bergen. Dieses
Runbook ist der **manuelle, hardware-gebundene** Teil: das Basis-Image einmal
herstellen und die Kette real durchspielen.

## 0. Zutaten (vorhanden)

- `iso/Win10_22H2_English_x64v1.iso` — Installationsmedium.
- `iso/Win10_22H2_auto.iso` — **Installations-ISO mit eingebetteter
  `/Autounattend.xml`**. Zwei Punkte sind entscheidend:
  1. Windows Setup liest die Antwortdatei zuverlaessig nur aus der **Wurzel der
     Installations-ISO** (Diskette/zweite DVD werden in der fruehen WinPE-Phase
     nicht gelesen -> Setup bleibt sonst bei der Sprach-/Regionsauswahl stehen).
  2. Die ISO muss **UDF** enthalten, sonst findet `etfsboot.com` beim Booten das
     `bootmgr` nicht (`CDBOOT: Couldn't find BOOTMGR`). `genisoimage -udf` kann
     UDF, hat aber ein 4-GiB-Limit -> `install.wim` (4,83 GB) vorher mit `wimlib`
     in `install.swm`-Teile splitten (Setup liest sie automatisch). xorriso
     scheidet aus, da es kein UDF schreibt.

  Bauen (braucht `7z`, `wimtools`, `genisoimage`):
  ```bash
  mkdir -p iso/win10-src
  7z x iso/Win10_22H2_English_x64v1.iso -oiso/win10-src/ -y
  cp iso/winprov-media/Autounattend.xml iso/win10-src/Autounattend.xml
  wimsplit iso/win10-src/sources/install.wim iso/win10-src/sources/install.swm 3800
  rm iso/win10-src/sources/install.wim
  genisoimage -udf -J -joliet-long -r -D -relaxed-filenames \
    -V CCCOMA_X64FRE_EN-US_DV9 \
    -b boot/etfsboot.com -no-emul-boot -boot-load-size 8 \
    -eltorito-alt-boot -e efi/microsoft/boot/efisys.bin -no-emul-boot \
    -o iso/Win10_22H2_auto.iso iso/win10-src/
  ```
- `iso/winprov.iso` / `iso/winprov.flp` — liefern `win-provision.ps1` beim
  Erststart (die eingebettete Autounattend.xml sucht sie auf allen Laufwerken).
  Neu bauen: `genisoimage -J -r -V KVRPROV -o iso/winprov.iso iso/winprov-media/`.
- `~/.ssh/kvr_vm` / `~/.ssh/kvr_vm.pub` — Labor-SSH-Key.

## 1. Build-VM anlegen + Installation starten (W1)

```bash
bash virtualisation/scripts/build-win-image.sh
```

Legt die VM `kvr-win-build` an (SATA-Platte `iso/windows10.vmdk`, NAT mit
SSH-Weiterleitung 127.0.0.1:2222 -> 22, COM1 in eine Datei) und startet sie
**sichtbar** (GUI). Die Windows-**Installation** laeuft voll unbeaufsichtigt
(~15 min, mehrere Neustarts) und legt den Admin-Nutzer `kvr` an.

### OOBE ueberspringen: Audit-Modus (einmaliger Handgriff)

Dieses Win10-22H2-Image ignoriert die klassischen OOBE-Skip-Einstellungen der
Antwortdatei (`SkipMachineOOBE`, `International-Core`, `Hide*`): die
`oobeSystem`-Phase wird zwar verarbeitet (`unattend.xml` ist nach
`C:\Windows\Panther\` kopiert, `wasPassProcessed="true"`) und erstellt das
`kvr`-Konto, aber der moderne OOBE (CloudExperienceHost) zeigt die Seiten
**"Let's start with region"** und die Tastaturauswahl trotzdem interaktiv an.
Zuverlaessiger Weg ist Microsofts eigener Mechanismus zum Anpassen eines Images
ohne OOBE — der **Audit-Modus**:

1. Sobald die VM bei **"Let's start with region. Is this right?"** steht:
   **Strg+Umschalt+F3** druecken. Windows startet neu direkt in den Audit-Modus
   (Auto-Login als Administrator-Kontext, kein OOBE — auch bei spaeteren Boots).
2. Auf dem Desktop den **Sysprep-Dialog** mit *Cancel* schliessen (NICHT
   sysprepen — das wuerde die OOBE neu ausloesen), eine etwaige Netzwerk-Abfrage
   mit *No* wegklicken.
3. **Erhoehte PowerShell** oeffnen (Start -> "powershell" -> Rechtsklick -> als
   Administrator; UAC mit *Yes*) und `win-provision.ps1` von der winprov-DVD
   starten:
   ```powershell
   Set-ExecutionPolicy Bypass -Scope Process -Force
   $s = Get-ChildItem D:\,E:\ -Filter win-provision.ps1 -EA Ignore |
        Select-Object -First 1 -ExpandProperty FullName
   & $s
   ```
   Das installiert OpenSSH (+ Key in `administrators_authorized_keys`, gilt fuer
   jeden Admin inkl. `kvr`), Python und setzt Test-Signing. Ende-Meldung:
   *"kvr-Windows-Provisionierung abgeschlossen. Neustart empfohlen"*.

Das Image bleibt dauerhaft im Audit-Modus (fuer eine Wegwerf-Labor-VM ok): bei
jedem Boot kommt es ohne OOBE hoch, `sshd` startet als Dienst automatisch.

**Fortschritt pruefen**, bis SSH antwortet:

```bash
ssh -p 2222 -i ~/.ssh/kvr_vm -o StrictHostKeyChecking=no kvr@127.0.0.1 hostname
```

Wenn das `kvr`/den Hostnamen zeigt, ist **W1 durch** (Boot -> SSH ->
Provisionierung). Kurz gegenpruefen:

```bash
ssh -p 2222 -i ~/.ssh/kvr_vm kvr@127.0.0.1 "python --version; bcdedit | findstr -i testsigning"
```

Erwartung: Python-Version + `testsigning Yes`.

### Bekannte Stolpersteine (alle geloest)
- **Kein SSH nach dem Klonen / langsamer Klon-Erstboot**: Ein Orchestrator-Klon
  ist fuer Windows "neue Hardware" (neue VM-UUID) und braucht beim ersten Boot
  laenger (Plug-and-Play). Darum wartet `wait_for_ssh` fuer Windows-Gaeste
  grosszuegiger (150 statt 48 Versuche). Fruehere Images setzten zusaetzlich
  `bcdedit /set debug on` + seriellen Kernel-Debug-Port; ohne echten Debugger am
  COM1-Ende machte das den Klon-Boot unzuverlaessig und verhinderte sogar das
  Schreiben des Minidumps (der Kernel bricht in den Debugger, statt den Bugcheck
  abzuschliessen). Darum ist Kernel-Debugging jetzt **aus** (`win-provision.ps1`),
  die Crash-Erfassung laeuft ueber die Minidumps. COM1 wird weiterhin auf eine
  Datei verdrahtet (`build-win-image.sh` bzw. Backend `serial_argv`), schadet
  also nicht.
- **`wait_for_ssh` meldet "nicht erreichbar", obwohl SSH verbindet**: Die
  OpenSSH-Default-Shell im Gast ist PowerShell, in der `true` kein Befehl ist
  (Exit 1). Die Bereitschafts-Probe nutzt fuer Windows daher `exit 0` (gueltig in
  bash wie PowerShell).
- **Setup bleibt bei Sprach-/Regionsauswahl stehen** (ganz am Anfang, nicht die
  OOBE-Region): Antwortdatei nicht in der ISO-Wurzel -> ISO wie in Schritt 0 neu
  bauen (eingebettete `/Autounattend.xml`).
- **OOBE-Region/Tastatur interaktiv**: erwartet, siehe Audit-Modus oben.
- Korrekturrunde noetig: `VBoxManage unregistervm kvr-win-build --delete`,
  `rm -f iso/windows10.vmdk`, dann Schritt 1 wiederholen.

## 2. Build-Tools im Gast installieren (Voraussetzung fuer W2)

Der grosse, langsame Schritt (GB-Downloads). VS Build Tools (C++) + WDK, damit
`setup-hevd-win.ps1` ein `msbuild` findet. Per SSH im Gast:

```powershell
# VS Build Tools mit C++-Workload
$u='https://aka.ms/vs/17/release/vs_BuildTools.exe'
Invoke-WebRequest $u -OutFile $env:TEMP\vs_bt.exe
Start-Process $env:TEMP\vs_bt.exe -Wait -ArgumentList `
  '--quiet','--wait','--norestart', `
  '--add','Microsoft.VisualStudio.Workload.VCTools','--includeRecommended'

# Windows SDK + WDK (passend zu VS 2022). WDK als eigenes Setup:
$w='https://go.microsoft.com/fwlink/?linkid=2196230'   # WDK fuer Win11/10
Invoke-WebRequest $w -OutFile $env:TEMP\wdksetup.exe
Start-Process $env:TEMP\wdksetup.exe -Wait -ArgumentList '/quiet','/norestart'
```

Hinweis: Die WDK-VS-Erweiterung (`.vsix`) wird vom WDK-Setup mitgeliefert; falls
`msbuild` die Treiber-Targets nicht findet, die `.vsix` aus
`C:\Program Files (x86)\Windows Kits\10\Vsix\...` einmal installieren.

## 3. HEVD laden + echter Fuzzing-Lauf (W2)

Config aktiv schalten und die Kette ueber den Orchestrator fahren:

```bash
cp config/config.hevd-windows.example.yaml config/config.yaml
```

```bash
.venv/bin/python -m virtualisation.main --os windows \
  --image iso/windows10.vmdk --backend virtualbox \
  --ssh-key ~/.ssh/kvr_vm \
  --driver-setup virtualisation/scripts/setup-hevd-win.ps1 \
  --iterations 5000
```

Der Orchestrator klont das Basis-Image, laedt HEVD (`setup-hevd-win.ps1`:
WDK-Build + Test-Signatur + `sc start`), fuzzt mit `kvr fuzz --os windows` und
holt Crashes. Ein echter HEVD-Bug loest einen **Bugcheck** aus: Windows schreibt
ein kleines Memory-Dump nach `C:\Windows\Minidump` und startet automatisch neu
(CrashControl). Der Orchestrator holt die Minidumps nach `vm-results/minidumps/`,
der `WindowsTarget` erkennt den Crash daran (`MinidumpWatcher`) und `kvr triage` /
`kvr report` machen daraus Crash-Datensaetze. `vm-results/serial.log` bleibt bei
abgeschaltetem Kernel-Debugging leer (s. Stolpersteine).

### Driver Verifier (optional, empfohlen)

`--driver-verifier` schaltet **Driver Verifier /standard** auf HEVD.sys scharf
(Special Pool, Force IRQL, Pool Tracking u.a.) — Pool-Overflows &c. werden sofort
als Bugcheck gefangen, statt evtl. unbemerkt zu bleiben:

```bash
.venv/bin/python -m virtualisation.main --os windows \
  --image iso/windows10.vmdk --backend virtualbox --ssh-key ~/.ssh/kvr_vm \
  --driver-setup virtualisation/scripts/setup-hevd-win.ps1 \
  --driver-verifier --iterations 5000
```

Verifier armt erst nach einem **Reboot**. Das Setup-Skript bekommt `-Verifier`,
schaltet Verifier scharf und setzt HEVD auf **Auto-Start**; der Orchestrator
rebootet den Gast danach und wartet erneut auf SSH — beim Boot laedt HEVD dann
unter Verifier. Nur mit `--driver-setup` sinnvoll und nur gegen das absichtlich
verwundbare HEVD im Labor. Erwartung: mehr/fruehere Bugchecks, also mehr
Minidumps auf demselben Weg wie oben.

**Wichtig:** Waehrend eines Orchestrator-Laufs die Build-VM `kvr-win-build`
ausgeschaltet lassen — der Lauf klont dieselbe `iso/windows10.vmdk`, und ein
laufender Zugriff wuerde das Medium sperren.

## 4. Reihenfolge kurz

1. `bash virtualisation/scripts/build-win-image.sh` -> Installation zusehen.
2. SSH klappt -> W1 ok.
3. Build-Tools im Gast installieren (Schritt 2).
4. VM ausschalten -> `iso/windows10.vmdk` ist das Basis-Image.
5. Orchestrator-Lauf mit `--driver-setup setup-hevd-win.ps1` -> W2 (HEVD-Crash).
