# VM-Runbook: echtes Kernel-Fuzzing

Dieser Leitfaden beschreibt, wie man `kvr` gegen einen **echten** Treiber in
einer **isolierten VM** einsetzt. Das Demo-Target (`--os demo`) braucht nichts
davon – es dient nur dazu, die Pipeline ohne Kernel vorzufuehren.

> ⚠️ **Nur in einer Wegwerf-VM und nur gegen autorisierte Ziele.** Ein echter
> Kernel-Bug kann die Maschine zum Absturz bringen (Oops/Panic/Bugcheck).
> Niemals auf dem Host oder gegen fremde Systeme. Lege den Scope in
> `config/config.yaml` unter `engagement` ab – er landet in jedem Report.

## Allgemeine Vorbereitung

1. VM aufsetzen (VMware/VirtualBox/QEMU/Hyper-V), **Snapshot** im sauberen
   Zustand anlegen – nach einem Absturz dorthin zuruecksetzen.
2. Python 3.10+ und `kvr` installieren (`pip install -e .`).
3. Ziel-Treiber in die VM bringen, fuer den eine **Autorisierung** vorliegt
   (eigener Treiber, Bug-Bounty-Scope, Forschungsobjekt).
4. Zum Ueben eignet sich ein absichtlich verwundbarer Treiber wie **HEVD**
   (HackSys Extreme Vulnerable Driver) – fuer Linux und Windows verfuegbar.

## Linux

Kernel mit Instrumentierung bauen/verwenden:

- `CONFIG_KASAN=y` – findet Use-after-free / Out-of-bounds (Crash im `dmesg`).
- `CONFIG_KCOV=y` – coverage-gefuehrtes Fuzzing (`/sys/kernel/debug/kcov`).
- `debugfs` mounten: `mount -t debugfs none /sys/kernel/debug`.

`config/config.yaml`:

```yaml
target:
  os: linux
  linux:
    interface: ioctl        # oder syscall / procfs
    device: /dev/hevd       # dein Geraete-Knoten
    ioctl_requests: []      # bekannte Codes hier eintragen -> Dictionary
    kmsg: true
fuzzing:
  coverage: true            # KCOV
  iterations: 0             # unbegrenzt
  dict_path: dicts/hevd.txt # optionale Dictionary-Datei
```

Starten (root fuer KCOV/kmsg):

```bash
sudo kvr fuzz --os linux --coverage
# Crashes triagieren und Report erzeugen:
kvr triage
kvr report --crash crashes/<id>.json
```

Crash-Erkennung liest `/dev/kmsg`; fuzze auf einer moeglichst **ruhigen** VM,
damit fremde Kernel-Meldungen keine Fehlalarme ausloesen.

## Windows

1. In der VM **Kernel-Debugging** aktivieren und WinDbg/KD von einem zweiten
   Rechner (oder via Netzwerk/seriell) anhaengen – so siehst du den Bugcheck
   live statt erst nach dem Reboot.
2. **Driver Verifier** fuer den Zieltreiber einschalten
   (`verifier /standard /driver ziel.sys`) – deckt mehr Speicherfehler auf.
3. Als Administrator ausfuehren.

`config/config.yaml`:

```yaml
target:
  os: windows
  windows:
    interface: ioctl
    driver_symlink: "\\\\.\\HackSysExtremeVulnerableDriver"
    ioctl_codes: [0x222003, 0x222007]   # bekannte Codes -> Dictionary
    watch_minidumps: true
fuzzing:
  iterations: 0
  dict_path: dicts/hevd.txt
```

Starten:

```powershell
kvr fuzz --os windows
kvr triage
kvr report --crash crashes\<id>.json
```

Fuer Windows gibt es kein KCOV; coverage-gefuehrtes Fuzzing laeuft ueber einen
externen Tracer: `WindowsTargetConfig.coverage_backend: winafl` liest
DynamoRIO-**drcov**-Dateien ein (kAFL/Intel-PT als externer Pfad). Einrichtung
des Harness siehe [../virtualisation/scripts/winafl-harness.md](../virtualisation/scripts/winafl-harness.md).

## Korpus pflegen

```bash
# Nach laengeren Laeufen den Korpus auf eine coverage-aequivalente Teilmenge
# reduzieren (nutzt die .cov-Sidecars):
kvr minimize
```

## Nach einem Crash

1. `crashes/<id>.bin` ist die Repro-Eingabe, `<id>.json` die Metadaten.
2. `kvr triage` dedupliziert und stuft ein, `kvr report` erzeugt den Entwurf.
3. VM auf den sauberen Snapshot zuruecksetzen und ggf. gezielt nachfuzzen.
