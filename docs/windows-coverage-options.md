# Windows-Coverage — Optionen und Plaene (dieser Host)

> Planungsdokument, kein gebauter Code. Haelt fest, welche Coverage-Wege unter
> Windows auf **diesem** Host ueberhaupt moeglich sind, und skizziert die Plaene.
> Ausloeser: W4-Gespraech "Live-Coverage im Gast bringen" (DynamoRIO + drrun).

## Hardware-Grenze (gemessen 2026-12-20)

- **CPU:** AMD Ryzen 7 5700X3D (`AuthenticAMD`) — **kein `intel_pt`**.
- **Virt:** VirtualBox; `/dev/kvm` nicht geladen; QEMU 8.2.2 vorhanden (mit
  TCG-Plugin-Unterstuetzung).

Folge: **Intel Processor Trace ist Intel-exklusiv — auf AMD nicht vorhanden.**
Damit sind die PT-basierten Kernel-Fuzzer (**kAFL / Nyx**) auf diesem Host
**unmoeglich** — unabhaengig von jedem Patch oder jeder Config. Sie braeuchten
zusaetzlich KVM/QEMU-Nyx statt VirtualBox. Jeder hier gangbare Weg muss **ohne
Intel PT** auskommen.

## Ueberblick

| Weg | Host-tauglich (AMD) | Coverage-Tiefe | Geschwindigkeit | Aufwand |
|---|---|---|---|---|
| kAFL / Nyx (Intel PT) | ❌ unmoeglich | echte Kernel-BBs | schnell | — |
| 1. drcov (WinAFL/DynamoRIO) | ✅ | flach (User-Mode-Harness) | mittel | mittel |
| 2. Breakpoint-Coverage aus PDB | ✅ | echte Kernel-BBs (HEVD.sys) | langsam | hoch, treiber-spezifisch |
| 3. QEMU-TCG + Coverage-Plugin | ✅ | echte Voll-System-BBs inkl. Kernel | sehr langsam | hoch (Backend-Wechsel) |
| 4. Bochs-Instrumentierung | ✅ | voll (jede Instruktion) | extrem langsam | hoch, eigener Aufbau |
| 5. AMD IBS/LBR (Sampling) | ✅ | unvollstaendig (Stichprobe) | schnell | — (fuer Fuzzing ungeeignet) |

Gemeinsamer Nenner: kvr liest bereits **drcov** (`src/kvr/targets/_winafl.py`).
Wege 1 und 3 koennen dieses Format liefern und haengen sich damit ohne weiteren
Parser an den vorhandenen coverage-gefuehrten Loop.

---

## Weg 1 — drcov (WinAFL / DynamoRIO) · Plan zum Live-Bringen

**Was es misst:** DynamoRIO `drcov` instrumentiert den **User-Mode-Prozess**
`harness.exe` und listet dessen durchlaufene Basic-Blocks. Es sieht **nicht** den
Kernel-Code des Treibers. Bei HEVD macht `harness.exe` pro Eingabe praktisch
denselben einen `DeviceIoControl` → Signal ~ "welcher ioctl-Pfad", flach. Nuetzlich
erst, wenn das Harness selbst nennenswerte Eingabe-Logik im User-Mode hat
(Struktur-/Grammatik-Parsing, viele ioctls).

**Stand:** Leser + Config + Anbindung + `harness.c` + Build-Skript stehen
(Commits cac6824, 5efe6db). Es fehlt der **Live-Pfad**: heute macht
`WindowsTarget.execute()` das `DeviceIoControl` in-process via ctypes — dabei
entsteht **nie** eine drcov-Datei.

**Plan (4 Teile):**

1. **Exec ueber drrun** (`src/kvr/targets/windows.py` + `config.py`): neue Felder
   `harness_exe`, `drrun_path`. Wenn Coverage + `coverage_backend=winafl` +
   `harness_exe` gesetzt: Payload in Temp-Datei, dann
   `drrun -t drcov -logdir <coverage_dir> -- <harness_exe> <input>` mit
   `HARNESS_DEVICE`/`HARNESS_IOCTL` aus der Config; danach `self._cov.collect()`.
   In-Process-ctypes bleibt Default. Lokal testbar (Kommandobau/env als reine
   Funktion, wie der Rest per RecordingRunner).
2. **Gast-Provisionierung** `virtualisation/scripts/setup-coverage-win.ps1`:
   DynamoRIO-Release laden + nach `C:\DynamoRIO` entpacken, `harness.exe` via
   `build-winafl-harness.ps1` bauen, `C:\cov` anlegen (idempotent). Vom
   Orchestrator **nach** der kvr-Installation ausfuehren (harness.c liegt erst
   dann im Gast — anders als der frueh laufende `--driver-setup`-Slot).
3. **Bergen**: `copy_out C:/cov → vm-results/coverage` + `_harvest_coverage`
   (zaehlt `*.log`, unique BBs; kurze Zusammenfassung).
4. **Live-Lauf** in der Wegwerf-VM.

**Risiken (zeigen sich erst im Gast):** hat das Golden Image die **VC-C++-Tools**
(`cl.exe`) fuer `harness.exe`? Klappt der **DynamoRIO-Download** im Gast? Langer
VM-Lauf. drrun-Start pro Testfall kostet Durchsatz.

**Bewertung:** Fuer HEVD wenig Mehrwert (bekannte Bugs); der Aufwand lohnt eher
fuer unbekannte Treiber mit reicher User-Mode-Harness-Logik.

---

## Weg 2 — Breakpoint-Coverage aus der PDB · Plan

**Idee:** Wir bauen HEVD.sys selbst → wir haben die **PDB/Symbole**. Daraus die
Basic-Block-Startadressen ziehen, im Gast per Kernel-Debugger (KD/WinDbg)
Software-Breakpoints setzen, bei Erst-Treffer zaehlen und den Breakpoint
entfernen (amortisiert → nur der erste Durchlauf kostet). Ergibt **echte
Kernel-BBs** — ganz ohne Intel PT, also **AMD-tauglich**.

**Plan:**
1. BB-Liste aus der PDB (z.B. `dia2dump`, `llvm-pdbutil`, oder Radare/r2) +
   Modulbasis zur Laufzeit → absolute Adressen.
2. KD-Skript/Controller (z.B. ueber `kd`/`cdb` oder `pykd`): `ba`/`bp` auf die
   BBs, Hit-Logging, Breakpoint-Entfernung nach Erst-Treffer.
3. Ausgabe im **drcov-Format** (module_id, offset) → `_winafl.py` liest es, der
   coverage-gefuehrte Loop funktioniert unveraendert.

**Grenzen:** langsam (jeder neue BB = ein Debugger-Stopp); pro Treiber neu
aufzusetzen; braucht die angehaengte KD-Verbindung (die wir fuer Bugcheck-Analyse
ohnehin wollen). Robuster Controller ist nicht trivial.

**Bewertung:** Der einzige Weg zu *echter, gezielter* HEVD-Kernel-Coverage auf
AMD ohne Emulation. Eigenes, abgegrenztes Projekt.

---

## Weg 3 — QEMU-TCG + Coverage-Plugin · Plan ("Host-Moeglichkeit")

**Idee:** Den Windows-Gast unter **QEMU rein emuliert** (TCG, **ohne KVM** — also
AMD-ok und ohne Intel PT) laufen lassen und ein **TCG-Plugin** anhaengen, das die
ausgefuehrten Basic-Blocks protokolliert. QEMUs `contrib/plugins/drcov.c` gibt
genau **drcov-Format** aus → `_winafl.py` liest es direkt. Erfasst wird
**Voll-System**-Ausfuehrung inkl. **Kernel** → echte Treiber-Coverage.

**Host-Stand:** QEMU 8.2.2 vorhanden, `-plugin` wird akzeptiert
(Plugin-Infra aktiv). Das drcov-Plugin wird aus den QEMU-contrib-Quellen passend
zur 8.2.2 gebaut (`make -C contrib/plugins`).

**Plan:**
1. Golden-Image (SATA/AHCI) als QEMU-`qcow2`/raw booten — kvr hat eine
   Backend-Abstraktion (`virtualisation/backends/`), also ein **QEMU-Backend**
   neben VirtualBox, statt VBox umzubauen.
2. `qemu-system-x86_64 -plugin ./libdrcov.so,...,arg="filename=/cov/run.log" ...`
   → drcov-Datei je Lauf. `coverage_module` filtert auf HEVD.sys (Modultabelle).
3. Bergen wie Weg 1 (`vm-results/coverage`).

**Grenzen:** **sehr langsam** (reine Emulation, 10–100x), Windows-Boot unter TCG
dauert; Snapshot/Reset-Strategie noetig, damit nicht jeder Testfall neu bootet.
Groesserer Infra-Schritt (neues Backend), aber vollstaendig AMD-tauglich und ohne
Spezialhardware.

**Bewertung:** Realistischster Weg zu *echter Kernel-Coverage auf diesem Host*,
wenn Geschwindigkeit zweitrangig ist. Nutzt das vorhandene drcov-Format.

---

## Weg 4 — Bochs-Instrumentierung (Bochspwn-Stil) · kurz

Bochs ist ein reiner Software-Emulator mit Instrumentierungs-Callbacks (jede
Instruktion, jeder Speicherzugriff) — AMD-ok, kein Host-Virt. Project Zeros
*Bochspwn* nutzt das fuer Kernel-Race-/Memory-Analyse. Fuer **Coverage** denkbar
(BB-Callbacks), aber **extrem langsam** und eigener Aufbau inkl. Windows-Image in
Bochs. Eher gezielte Analyse als Dauer-Fuzzing. Nur als Option notiert.

## Weg 5 — AMD IBS / LBR (Sampling) · kurz

AMD bietet **Instruction-Based Sampling** und **Last Branch Records** — das sind
**Stichproben**, kein vollstaendiger Ausfuehrungs-Trace. Fuer coverage-gefuehrtes
Fuzzing (jeden neuen Pfad erkennen) **ungeeignet**; nur der Vollstaendigkeit
halber genannt.

## Ergaenzend (keine Coverage) — Driver Verifier

Orthogonal zu allen Wegen: **Driver Verifier** (`verifier.exe`) auf HEVD.sys
verschaerft die Bug-Erkennung (Special Pool, IRQL-Checks, …) → mehr/frueherer
Bugcheck. Kombinierbar mit jedem Coverage-Weg und billig; eigener kleiner Schritt
wert, unabhaengig von Coverage.

---

## Empfehlung / Reihenfolge

1. **HEVD selbst (bekannte Bugs):** Coverage bringt wenig. drcov (Weg 1) als
   dokumentierte **flache, optionale** Stufe belassen; nicht live bringen, solange
   HEVD das Ziel ist. Stattdessen ggf. **Driver Verifier** anschalten (billiger
   Mehrwert).
2. **Unbekannte Treiber, echte Kernel-Coverage gewollt, Geschwindigkeit egal:**
   **Weg 3 (QEMU-TCG + drcov-Plugin)** ist der beste host-taugliche Weg — nutzt
   das vorhandene drcov-Format, braucht aber ein QEMU-Backend und ist langsam.
3. **Gezielte HEVD-Kernel-Coverage ohne Emulation:** **Weg 2 (Breakpoint aus
   PDB)** — real, aber langsam und treiber-spezifisch.
4. **Intel-PT-Wege (kAFL/Nyx):** erst auf einem **Intel-Host mit PT** + KVM/QEMU
   wieder ein Thema. Auf diesem AMD-Host ausgeschlossen.
