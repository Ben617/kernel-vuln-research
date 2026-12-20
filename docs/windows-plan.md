# Windows-Kernel-Fuzzing — Plan (HEVD-Windows)

> ⚠️ **Nur in einer isolierten Wegwerf-VM.** HEVD ist absichtlich verwundbar;
> ein `DeviceIoControl` gegen den Treiber kann die **ganze Maschine** zum
> Bugcheck (BSOD) bringen. Nie gegen einen produktiven Windows-Host, nie gegen
> fremde Treiber ohne Autorisierung.

Dieses Dokument plant den Windows-Zweig als Gegenstueck zum Linux-Pfad
([hevd-linux.md](hevd-linux.md), [stufe-b-plan.md](stufe-b-plan.md)).

## Ausgangslage — was schon fertig ist

Der **Windows-Teil auf der kvr-Seite ist bereits real** (kein Stub):

- `src/kvr/targets/windows.py` — `ioctl` (`DeviceIoControl` gegen
  `driver_symlink`), `syscall` (ntdll `Nt*` aus Positivliste), Hang-Timeout je
  Testfall, `MinidumpWatcher` (neue `C:\Windows\Minidump\*.dmp` = Bugcheck),
  drcov-Coverage-Einlesung. Laeuft nur unter Windows, auf Linux mypy-pruefbar.
- `src/kvr/config.py::WindowsTargetConfig` — `driver_symlink`, `ioctl_codes`,
  `out_size`, `allowed_syscalls`, `minidump_dir`, `watch_minidumps`,
  `coverage_backend`.
- `virtualisation/ssh.py` — Transport (`ssh`/`scp`, `wait_for_ssh`) ist
  **generisch** und mit Windows-OpenSSH nutzbar.
- `virtualisation/backends/virtualbox.py::serial_argv` — serielle Konsole
  (COM1 -> Host-Datei) ist vorhanden und wird schon fuer Linux benutzt; derselbe
  Weg faengt den Windows-Bugcheck-Text ab.
- `virtualisation/scripts/winafl-harness.md` — Runbook fuer WinAFL/DynamoRIO
  (drcov), das kvr bereits parst.
- Bereit liegen: `iso/Win10_22H2_English_x64v1.iso`, `iso/Windows11_Client_x64_en-us_26300_9457.iso`.

## Die Luecke — Orchestrierung

`virtualisation/main.py` ist vollstaendig auf **Linux/cloud-init** gebaut:
NoCloud-Seed-ISO, `sudo`, `apt`/`dpkg`, `tar`+`venv`. Windows hat davon nichts.
Es fehlen:

1. **Guest-Provisionierung** fuer Windows (cloud-init liest kein Windows-Image).
2. **Treiber laden**: Test-Signing aktivieren + `HEVD.sys` per Dienst starten.
3. **Bugcheck-Erfassung**: ein BSOD startet die Maschine neu — Crash-Text/Dump
   muss ueber Serial/Minidump geborgen werden.
4. Ein **`--os windows`-Pfad** in `main.py`, der die Linux-isms umgeht.

Transport (SSH) und Serial-Capture werden **wiederverwendet** — die Linux-isms
liegen in `main.py`, nicht in `ssh.py`.

## Grundsatzentscheidungen (festgelegt)

1. **Unbeaufsichtigte Installation per `autounattend.xml`.** Die Windows-VM wird
   vollautomatisch aus der Installer-ISO installiert und provisioniert (OpenSSH,
   Test-Signing, Python, Build-Werkzeuge). Ergebnis einmal als Basis-Image
   snapshotten, dann pro Lauf klonen (wie `debian.vmdk`). Hinweis: autounattend
   ist sproeder als ein von Hand gebautes Image — W1 rechnet Debug-Schleifen ein.
2. **Win10 22H2 zuerst.** Kein TPM-2.0-/Secure-Boot-Zwang, kleineres Image.
   Win11 26300 spaeter als zweites Ziel.
3. **OpenSSH Server** (Windows-Feature) als Kontrollpfad -> `ssh.py`
   wiederverwenden; kein WinRM noetig.
4. **HEVD.sys selbst mit dem WDK bauen.** VS Build Tools + WDK werden per
   autounattend/Setup-Schritt installiert; HEVD.sys wird aus der Quelle gebaut
   und per `sc create hevd type=kernel ...; sc start hevd` geladen (Test-Signing
   erlaubt das unsignierte Modul).
5. **Crash**: primaer Minidump-Harvest nach dem automatischen Neustart (Watcher
   existiert) **plus** serielle Konsole fuer den Bugcheck-Text. KD/WinDbg optional.
6. **Coverage**: erst **ohne** (crash-first, wie Linux „demo-first"); WinAFL/
   drcov spaeter.

## Phasen

### W1 — autounattend.xml + Kontrollpfad (Fundament) — CODE ERLEDIGT (Commit fa972c1)
> Gebaut: `virtualisation/winprov.py`, `--os windows`-Verzweigung in `main.py`,
> `scripts/autounattend-win10.xml` + `scripts/win-provision.ps1`. Offen: echte
> Validierung (Win10-Installation + Smoke-Lauf) auf Hardware.

- `autounattend.xml` fuer Win10 22H2 bauen (unbeaufsichtigte Installation):
  Benutzer `kvr` + Auto-Login, **OpenSSH Server** an + Public-Key
  (`~/.ssh/kvr_vm.pub`), **Test-Signing** an (`bcdedit /set testsigning on`),
  **Python 3**, automatischer Neustart + **kleines Memory-Dump** bei Bugcheck.
  Die ISO mit eingelegtem `autounattend.xml` als zweites Laufwerk booten; das
  installierte Ergebnis einmal als `iso/windows10.vmdk` snapshotten.
- `virtualisation/main.py`: `--os windows`-Verzweigung. cloud-init/`sudo`/`apt`
  nur fuer Linux; fuer Windows direkt per SSH `powershell`-Kommandos, kvr per
  `scp` + `python -m venv` im Gast. `_sudo_prefix()` -> `""` fuer Windows.
- `virtualisation/winprov.py` fuer die Windows-spezifischen Schritte + ein
  `scripts/autounattend-win10.xml` als Vorlage.
- **Beweis**: `kvr fuzz --os windows` gegen ein harmloses Ziel/Target-Smoke im
  Gast — Kette Boot -> SSH -> kvr laeuft.

### W2 — HEVD.sys (WDK-Build) laden + Bugcheck erfassen — CODE ERLEDIGT (Commit fa972c1 → ff...)
> Gebaut: `scripts/setup-hevd-win.ps1` (WDK-Build + Test-Signatur + sc
> create/start), Windows-Bugcheck-Parser `extract_bugchecks` in
> `targets/windows.py`, OS-aware `_harvest_serial_crashes` + `_harvest_minidumps`
> im Orchestrator (holt `C:\Windows\Minidump` vor dem Entfernen der VM),
> `config/config.hevd-windows.example.yaml` (13 CTL_CODEs ab 0x222003). Offen:
> echter HEVD-Windows-Lauf auf Hardware (braucht VS Build Tools + WDK im Image).

- Build-Werkzeuge (VS Build Tools + WDK) per autounattend/Setup-Schritt
  installieren; `HEVD.sys` aus der Quelle **selbst bauen** (`setup-hevd-win.ps1`,
  Analog zu `setup-hevd-linux.sh`), dann `sc create hevd type=kernel ...;
  sc start hevd`. Device `\\.\HackSysExtremeVulnerableDriver`.
- Bugcheck: COM1 -> `vm-results/serial-win.log` (via `serial_argv`); Gast auf
  Auto-Neustart + Minidump; Orchestrator holt nach dem Lauf
  `C:\Windows\Minidump\*.dmp` + serial-win.log (Analog zu
  `_harvest_serial_crashes`).
- `config/config.hevd-windows.example.yaml`: `driver_symlink`, `ioctl_codes`
  (HEVD-Windows-CTL_CODEs), `out_size`.
- **Lauf**: echter HEVD-Windows-Bug (z.B. Stack-Overflow).

### W3 — Recon fuer Windows (CTL_CODE)

> Gebaut: `recon/ioctl.py` (`parse_ctl_code_macros`, `ctl_code`,
> `decode_ctl_code`, `CtlCodeSpec`; DDK-Standardkonstanten vorbelegt, HEVD-
> Wrapper-Idiom expandiert), OS-Erkennung + Geraete-Symlink-Erkennung in
> `recon/source.py` (`recon_text` schaltet bei `CTL_CODE(...)` auf Windows),
> OS-abhaengiges `target.windows`-Fragment in `recon/emit.py`, CLI-Zusammenfassung
> OS-bewusst. `kvr recon <win-quellen>` liefert dasselbe direkt uebernehmbare
> Fragment wie `config/config.hevd-windows.example.yaml` (0x222003 ff.).

- `src/kvr/recon/ioctl.py`: `CTL_CODE(DeviceType, Function, Method, Access)`
  parsen -> Code `(DeviceType<<16)|(Access<<14)|(Function<<2)|Method`. Das
  HEVD-Windows-Wrapper-Idiom (`#define HEVD_IOCTL_X CTL_CODE(...)`) analog zur
  schon gebauten `_IO*`-Wrapper-Aufloesung.
- `emit`: `target.windows`-Fragment. Damit dieselbe
  Auto-Config -> Fuzzing-Schleife wie unter Linux.

### W4 — Coverage (optional, spaeter)

> Gebaut: drcov-Leser `src/kvr/targets/_winafl.py` + Config
> (`coverage_backend: none|winafl|kafl`, `coverage_dir`, `coverage_module`) +
> Anbindung in `targets/windows.py` + Runbook `winafl-harness.md` (Commit
> cac6824). Dazu jetzt das echte Harness `virtualisation/scripts/harness.c`
> (ein `DeviceIoControl` pro Eingabe; lokal mit gcc baubar/testbar ueber den
> Dry-Run-Pfad, unter `_WIN32` der echte Treiber-Pfad) und der MSVC-Build-Helfer
> `build-winafl-harness.ps1`. Offen (bewusst, braucht die Lab-VM): DynamoRIO im
> Gast + Orchestrator-Lauf unter `drrun` mit Bergen von `coverage_dir`.
>
> Zum Live-Bringen und zu echter Kernel-Coverage: siehe
> [`windows-coverage-options.md`](windows-coverage-options.md). Kurz: Dieser Host
> ist **AMD (kein Intel PT)** -> **kAFL/Nyx unmoeglich**; drcov bleibt flach
> (User-Mode-Harness). Echte Kernel-Coverage auf AMD nur ueber QEMU-TCG+Plugin
> (langsam) oder Breakpoint-Coverage aus der PDB.

- WinAFL/DynamoRIO-`drcov`-Harness (`winafl-harness.md`),
  `coverage_backend: drcov`, `coverage_dir`. Erst wenn Crash-Finden steht.

## Reihenfolge

W1 (Fundament, groesster Brocken) -> W2 (erster echter Bug) -> W3 (Auto-Config)
-> W4 (Coverage). W1+W2 bringen den Hauptnutzen: der ganze Kreis einmal unter
Windows. W3 schliesst an die bereits validierte Recon-Pipeline an.

## Entscheidungen (festgelegt)

- **OS-Version**: Win10 22H2 (`iso/Win10_22H2_English_x64v1.iso`). Win11 spaeter.
- **HEVD.sys**: selbst mit dem WDK bauen.
- **Provisionierung**: `autounattend.xml` (unbeaufsichtigte Installation).

## Abgrenzung / Grenzen

- **Kein produktiver Host.** Ausschliesslich Wegwerf-VM.
- **Test-Signing** oeffnet die Maschine fuer unsignierte Treiber — nur im Labor.
- Zuverlaessige Live-Bugcheck-Analyse braucht KD/WinDbg; der Minidump-Watcher
  ist Best-Effort ueber Laeufe hinweg (ein Bugcheck rebootet die VM).
