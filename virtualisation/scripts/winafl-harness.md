# Windows-Coverage-Harness (WinAFL / kAFL)

Unter Windows gibt es kein KCOV. Coverage-gefuehrtes Fuzzing braucht einen
externen Tracer. Dieses Runbook beschreibt die Anbindung, die kvr ueber
`target.windows.coverage_backend` erwartet. **Nur in einer isolierten VM mit
angehaengtem Kernel-Debugger (WinDbg/KD).**

## Variante A: WinAFL + DynamoRIO (drcov)

kvr liest das **drcov**-Format ein (DynamoRIO). Das Harness ist ein kleines
User-Mode-Programm, das genau einen Testfall per `DeviceIoControl` an den
Zieltreiber schickt; DynamoRIOs `drcov`-Tool schreibt dabei pro Lauf eine
`*.log` mit den durchlaufenen Basic-Blocks.

Fertiges Harness liegt bei: [`harness.c`](harness.c) (`harness.exe <input-file>`:
Datei lesen, Geraet oeffnen, ein `DeviceIoControl`, schliessen). Bauen mit MSVC
in der Lab-VM ueber [`build-winafl-harness.ps1`](build-winafl-harness.ps1):

```powershell
.\build-winafl-harness.ps1                      # HEVD-Defaults
.\build-winafl-harness.ps1 -Ioctl 0x22200B      # anderen CTL_CODE einkompilieren
```

Geraet und CTL_CODE gehen auch zur Laufzeit ohne Neubau (`$env:HARNESS_DEVICE`,
`$env:HARNESS_IOCTL`). Das Harness ist auf `-target_method fuzz` ausgelegt
(WinAFL persistent mode, s.u.).

Pro Testfall unter drcov ausfuehren (schreibt `drcov.harness.<pid>.log`):

```bat
drrun.exe -t drcov -dump_text -logdir C:\cov -- harness.exe C:\cur\input.bin
```

- `-dump_text` ist optional; kvr parst auch die binaere BB-Tabelle.
- `coverage_dir` in der Config zeigt auf `C:\cov`; kvr nimmt jeweils die
  **neueste** `*.log` als Coverage des letzten Testfalls.
- `coverage_module` (z.B. `mydriver.sys`) filtert auf den Zieltreiber.

Fuer echtes, schnelles Fuzzing treibt ueblicherweise **WinAFL** selbst die
Schleife (persistent mode):

```bat
afl-fuzz.exe -i in -o out -D C:\DynamoRIO\bin64 ^
  -t 5000 -coverage_module mydriver.sys ^
  -target_module harness.exe -target_method fuzz -nargs 1 ^
  -- harness.exe @@
```

kvr nutzt die drcov-Dateien dann fuer Korpus-Priorisierung und Triage/Bewertung;
der Mutations-Loop kann wahlweise kvr (per-Testfall-drcov wie oben) oder WinAFL
sein.

## Variante B: kAFL (Intel PT)

kAFL traced ueber Intel Processor Trace im Hypervisor den **gesamten Gast inkl.
Kernel** – ideal fuer Treiber ohne Instrumentierung, aber mit eigenem Stack
(modifiziertes KVM + QEMU, Intel-CPU mit PT). Hier `coverage_backend: kafl`
setzen; die Coverage entsteht in der kAFL-Schleife, nicht in kvr. Siehe das
kAFL-Projekt fuer Setup. kvr uebernimmt Seeds, Triage und Klassifizierung.

## Config

```yaml
target:
  os: windows
  windows:
    interface: ioctl
    driver_symlink: "\\\\.\\MyDriver"
    coverage_backend: winafl      # none | winafl | kafl
    coverage_dir: "C:/cov"
    coverage_module: "mydriver.sys"
fuzzing:
  coverage: true
```
