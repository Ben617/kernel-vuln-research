# Windows-Golden-Image bauen + W1/W2 durchspielen

> ⚠️ Nur im isolierten Testlabor. Das Image aktiviert Test-Signing, oeffnet SSH
> und laedt am Ende einen absichtlich verwundbaren Treiber (HEVD). Niemals auf
> einem produktiven Rechner.

Was der Code schon kann (W1/W2 gemergt): den Windows-Gast ansteuern, HEVD mit dem
WDK bauen/laden, Bugchecks per Minidump + serieller Konsole bergen. Dieses
Runbook ist der **manuelle, hardware-gebundene** Teil: das Basis-Image einmal
herstellen und die Kette real durchspielen.

## 0. Zutaten (vorhanden)

- `iso/Win10_22H2_English_x64v1.iso` — Installationsmedium.
- `iso/winprov.flp` — Antwortdatei als **Diskette** (autounattend.xml +
  win-provision.ps1). Windows Setup durchsucht `A:\` schon in der fruehen
  WinPE-Phase zuverlaessig; eine zweite DVD oft nicht -> sonst bleibt Setup bei
  der Sprach-/Regionsauswahl stehen. Neu bauen falls noetig:
  ```bash
  dd if=/dev/zero of=iso/winprov.flp bs=512 count=2880 status=none
  mformat -i iso/winprov.flp -f 1440 ::
  mcopy -i iso/winprov.flp iso/winprov-media/autounattend.xml ::/autounattend.xml
  mcopy -i iso/winprov.flp iso/winprov-media/win-provision.ps1 ::/win-provision.ps1
  ```
- `iso/winprov.iso` — dieselben Dateien zusaetzlich als CD (Fallback + liefert
  win-provision.ps1 beim Erststart). Neu bauen:
  ```bash
  genisoimage -J -r -V KVRPROV -o iso/winprov.iso iso/winprov-media/
  ```
- `~/.ssh/kvr_vm` / `~/.ssh/kvr_vm.pub` — Labor-SSH-Key.

## 1. Build-VM anlegen + Installation starten (W1)

```bash
bash virtualisation/scripts/build-win-image.sh
```

Legt die VM `kvr-win-build` an (SATA-Platte `iso/windows10.vmdk`, NAT mit
SSH-Weiterleitung 127.0.0.1:2222 -> 22) und startet sie **sichtbar** (GUI) — beim
ersten, noch nicht validierten Lauf willst du zusehen koennen. Die Installation
laeuft unbeaufsichtigt (~20-40 min, mehrere Neustarts), legt den Admin-Nutzer
`kvr` an und fuehrt beim Erststart `win-provision.ps1` aus.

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

### Wenn die Installation haengt oder nicht unbeaufsichtigt durchlaeuft
Die `autounattend.xml` ist bis hier **nicht real erprobt** — rechne mit ein, zwei
Korrekturrunden. Typische Stellen: Setup findet die autounattend.xml auf dem
zweiten DVD nicht (dann Inhalt von `iso/winprov-media/` auf einen FAT-USB-Stick
legen und diesen statt `winprov.iso` anhaengen), oder ein Partitions-/Produkt-
schluessel-Schritt haelt an (Meldung in der GUI lesen, `autounattend-win10.xml`
anpassen, ISO neu bauen, VM `unregistervm --delete` und Schritt 1 wiederholen).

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
holt Crashes. Ein echter HEVD-Bug loest einen **Bugcheck** aus: die geborgenen
Minidumps landen unter `vm-results/minidumps/`, der BSOD-Text (COM1) unter
`vm-results/serial.log`; beide werden zu Crash-Datensaetzen (`kvr triage` /
`kvr report`).

**Wichtig:** Waehrend eines Orchestrator-Laufs die Build-VM `kvr-win-build`
ausgeschaltet lassen — der Lauf klont dieselbe `iso/windows10.vmdk`, und ein
laufender Zugriff wuerde das Medium sperren.

## 4. Reihenfolge kurz

1. `bash virtualisation/scripts/build-win-image.sh` -> Installation zusehen.
2. SSH klappt -> W1 ok.
3. Build-Tools im Gast installieren (Schritt 2).
4. VM ausschalten -> `iso/windows10.vmdk` ist das Basis-Image.
5. Orchestrator-Lauf mit `--driver-setup setup-hevd-win.ps1` -> W2 (HEVD-Crash).
