# kvr – Kernel Vulnerability Research

[![CI](https://github.com/Ben617/kernel-vuln-research/actions/workflows/ci.yml/badge.svg)](https://github.com/Ben617/kernel-vuln-research/actions/workflows/ci.yml)

Modulares Python-Grundgeruest fuer die **autorisierte** Suche nach Schwachstellen
in Linux- und Windows-Kerneln (Bug-Bounty / Responsible Disclosure / Research im
eigenen Labor).

Das Projekt liefert die komplette **Infrastruktur** – Orchestrierung,
Target-Abstraktion, Fuzzing-Schleife, Crash-Triage und Report-Erzeugung.
Die Linux- und Windows-Targets (ioctl / syscall / procfs bzw.
DeviceIoControl / ntdll), coverage-gefuehrtes Fuzzing ueber KCOV,
struktur-bewusste Mutation mit Dictionary, die coverage-basierte
Korpus-Priorisierung und ein simuliertes Demo-Target sind real implementiert
und durch Tests abgedeckt. Die noch offenen Punkte stehen unter
[Roadmap](#roadmap--naechste-schritte).

> ⚠️ **Rechtliches & Scope.** Setze dieses Werkzeug ausschliesslich gegen Systeme
> ein, die dir gehoeren, oder fuer die du eine **ausdrueckliche, schriftliche
> Erlaubnis** hast (eigene VM, Testlabor, Bug-Bounty-Programm im gueltigen Scope).
> Unautorisiertes Testen fremder Systeme ist strafbar. Fuzze Kernel **nur in
> isolierten VMs** – Abstuerze koennen das Host-System destabilisieren. Der
> konfigurierte Scope wird in jeden Report geschrieben.

## Architektur

```
src/kvr/
├── cli.py            # Typer-CLI: fuzz / triage / report / targets / version
├── config.py         # YAML-Config laden & validieren (pydantic)
├── logging_setup.py  # zentrales Logging (rich)
├── core/
│   └── session.py    # Research-Session: verdrahtet Config + Target + Engine
├── targets/          # Abstraktion des Fuzzing-Ziels
│   ├── base.py       #   abstrakte Basisklasse (Target)
│   ├── linux.py      #   Linux: syscall / ioctl / procfs (+ KCOV)
│   ├── windows.py    #   Windows: ioctl / syscall
│   ├── demo.py       #   simulierter verwundbarer Treiber (Demo/E2E)
│   └── _kcov.py      #   KCOV-Anbindung (Coverage)
├── fuzzing/
│   ├── engine.py     # Fuzzing-Schleife (Feedback, Crash-Dedup)
│   ├── mutator.py    # struktur-bewusste Mutation
│   ├── dictionary.py # Magic-Values / Token-Dictionary
│   ├── scheduler.py  # Korpus-Priorisierung + Minimierung
│   └── corpus.py     # Korpus-/Seed-Verwaltung (+ Coverage-Sidecars)
├── triage/
│   ├── crash.py      # Crash-Datenmodell
│   └── analyzer.py   # Dedup (Stack-Hashing) + Severity + Exploitability
└── reporting/
    └── report.py     # Markdown-Report fuer die Einreichung
```

## Installation

Linux / macOS (bash):

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

> Auf Debian/Ubuntu ist ggf. vorher `sudo apt install python3-venv` noetig,
> damit `python3 -m venv` ein funktionierendes `pip` mitbringt.

Windows (PowerShell):

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

## Schnellstart

```bash
# Konfiguration anlegen (Windows: 'copy' statt 'cp')
cp config/config.example.yaml config/config.yaml

# Verfuegbare Ziele auflisten
kvr targets

# Demo: simulierter verwundbarer Treiber – findet den eingebauten Bug ohne VM
kvr fuzz --os demo --coverage --iterations 20000

# Trockenlauf der Fuzzing-Schleife (Stub-Target, keine echte Kernel-Interaktion)
kvr fuzz --os stub --iterations 100 --dry-run

# Crash-Verzeichnis triagieren
kvr triage

# Report aus einem Crash erzeugen
kvr report --crash crashes/<id>.json

# Korpus nach laengeren Laeufen minimieren
kvr minimize
```

Fuer echtes Fuzzing gegen einen Treiber in einer VM: siehe
[docs/VM-SETUP.md](docs/VM-SETUP.md).

Konkrete Leitfaeden:

- **Stufe A** – scharfer Lauf gegen den Uebungstreiber `kvr_vuln` (Schritt fuer
  Schritt): [docs/stufe-a-setup.md](docs/stufe-a-setup.md).
- **Stufe B** – gegen echten Kernel-Code (Plan, Vorlagen, offene Schritte):
  [docs/stufe-b-plan.md](docs/stufe-b-plan.md).

## Entwicklung

```bash
pytest                              # Tests
ruff check src tests virtualisation # Lint (wie in der CI)
mypy src virtualisation             # statische Typpruefung
```

## VM-Orchestrierung (`virtualisation/`)

Das Submodul `virtualisation/` erkennt die auf dem Host verfuegbaren
Hypervisoren (KVM/QEMU, VirtualBox, VMware, vSphere), setzt in einer isolierten
VM ein Ziel auf, kopiert `kvr` hinein, fuehrt einen Lauf aus und holt
Crashes/Report zurueck. Pro Hypervisor ein Modul unter `virtualisation/backends/`,
dazu `detect.py` (Erkennung + Auto-Auswahl) und `main.py` (Orchestrator).

```bash
# Nur erkennen, welche Backends dieser Host hat:
python -m virtualisation.main --detect-only

# Kompletten Kommandoplan zeigen, ohne etwas auszufuehren:
python -m virtualisation.main --image disk.vdi --dry-run

# Echter Lauf (demo-first: braucht keinen Spezialkernel):
python -m virtualisation.main --backend virtualbox --image disk.vdi --os demo
```

> **Demo-first.** Der Standardlauf fuzzt im Gast das Demo-Target (`--os demo`)
> und beweist so die ganze Kette auf einer echten VM ohne instrumentierten
> Kernel. Fuer echtes Fuzzing (`--os linux`) ein vom Nutzer bereitgestelltes
> Gast-Image mit KASAN/KCOV-Kernel + Zieltreiber verwenden – dasselbe Interface.

### Provisionierung per cloud-init

Die Provisionierung (`virtualisation/cloudinit.py`) erzeugt eine NoCloud-Seed-ISO
(`user-data`/`meta-data`), die den Nutzer anlegt, den SSH-Public-Key hinterlegt
(Default: `~/.ssh/id_ed25519.pub`) und `python3-venv`/`git` installiert. Die ISO
wird neben dem Image eingehaengt (bei VirtualBox als DVD, bei QEMU als zweites
Laufwerk).

> **Image-Anforderung.** cloud-init wird von einem **Cloud-Image** gelesen, nicht
> von einer netinst-/Installer-ISO. Fuer VirtualBox auf x86_64 ein **amd64**
> Debian-Cloud-Image nehmen und nach VDI/VMDK wandeln, z.B.:
>
> ```bash
> # genericcloud-Image holen (qcow2) und fuer VirtualBox konvertieren:
> qemu-img convert -O vmdk debian-13-genericcloud-amd64.qcow2 debian.vmdk
> python -m virtualisation.main --backend virtualbox --image debian.vmdk --os demo
> ```
>
> Eine netinst-ISO (Installer) braucht stattdessen preseed/autoinstall – das ist
> hier **nicht** implementiert.

Fuer VirtualBox + `genericcloud` sind drei Dinge noetig (sonst ist der Gast nicht
per SSH erreichbar), alle im Code hinterlegt:

- **virtio-scsi** fuer die Root-Platte – das schlanke initramfs hat keinen
  AHCI/SATA-Treiber (sonst findet der Gast die Platte nicht).
- **virtio-net** fuer die NIC (`--nictype1 virtio`) – der e1000-Default-Treiber
  fehlt im Image, sonst gibt es im Gast **gar keine** Netzwerkschnittstelle.
- eine **`network-config`** in der Seed-ISO (DHCP auf `en*`/`eth*`) – sonst
  laesst cloud-init die Schnittstelle `unmanaged` (keine IP, kein Netz).

Jeder Lauf bootet eine **Pro-Lauf-Arbeitskopie** des Images (VBox `clonemedium`
nach `vm-results/<name>-disk.vmdk`); das Basis-Image bleibt unveraendert und
cloud-init laeuft jedes Mal frisch. Beim Aufraeumen loest das Backend erst alle
Medien und ruft `unregistervm --delete` (schuetzt das Basis-Image) und entfernt
dann den Klon per `closemedium --delete`. Mit `--reuse-base-image` wird statt-
dessen das Basis-Image direkt gebootet (schneller, aber es wird veraendert).

### Echtes Fuzzing (`--os linux`) + Zieltreiber

Fuer echtes Fuzzing laeuft `kvr` im Gast unter `sudo` (fuer `/dev/kmsg`/KCOV).
Ein Treiber-Setup-Skript (`--driver-setup`) wird per SSH im Gast ausgefuehrt –
und zwar **nach** einem evtl. Kernel-Reboot (`--kernel-deb`, s.u.), damit das
Modul gegen den tatsaechlich laufenden Kernel gebaut wird. Beispiel mit HEVD:

```bash
python -m virtualisation.main --backend virtualbox --image debian.vmdk \
  --os linux --driver-setup virtualisation/scripts/setup-hevd-linux.sh --snapshot
```

`--snapshot` legt vor dem Fuzzing den Snapshot `pre-fuzz` an (zum Zuruecksetzen
nach einem Crash). Danach `config.yaml` → `target.linux.device` auf den
Geraeteknoten des Treibers zeigen lassen.

**Restore-Schleife** (`--restore-rounds N`): Fuzzt in N Runden und setzt die VM
nach jeder Runde auf `pre-fuzz` zurueck – so startet jede Runde aus einem
sauberen Kernelzustand (wichtig, wenn ein Crash die Maschine haengen laesst),
behaelt aber den gewachsenen Korpus (er wird herausgeholt und nach dem Restore
erneut eingespielt). Der Snapshot wird dabei NACH der kvr-Installation gezogen,
damit das Zuruecksetzen kvr und den Treiber behaelt. Impliziert `--snapshot`.

```bash
python -m virtualisation.main --backend virtualbox --image debian.vmdk \
  --os linux --driver-setup virtualisation/scripts/setup-vuln-mod.sh \
  --restore-rounds 5
```

### Runbook: echtes KASAN/KCOV-Fuzzing

Zuverlaessige Bug-Erkennung (KASAN) und coverage-gefuehrtes Fuzzing (KCOV)
brauchen einen **eigens gebauten Kernel** mit `CONFIG_KASAN=y`/`CONFIG_KCOV=y`.
Ein Standard-Cloud-Kernel hat beides nicht – dann gibt es nur Oops/Panic-
Erkennung ueber `/dev/kmsg` und keine Coverage. Ablauf:

1. **KASAN/KCOV-Kernel bauen** (auf einem starken Build-Host, dauert ~1-3 h;
   das Fragment `virtualisation/scripts/kasan-kcov.config` listet die Optionen):

   ```bash
   git clone --depth 1 -b v6.6 \
     https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git linux-src
   virtualisation/scripts/build-kasan-kernel.sh linux-src   # -> kernel-out/*.deb
   ```

2. **Kernel provisionieren + verwundbaren Uebungstreiber laden.** Der
   Orchestrator spielt das `.deb` in den Gast, rebootet hinein und baut dann
   `kvr_vuln` (winziger, absichtlich verwundbarer Treiber -> `/dev/kvr-vuln`,
   zuverlaessiges KASAN-Ziel) gegen den neuen Kernel:

   ```bash
   python -m virtualisation.main --backend virtualbox --image debian.vmdk \
     --os linux \
     --kernel-deb kernel-out/linux-image-6.6.0-kasan_*.deb \
     --driver-setup virtualisation/scripts/setup-vuln-mod.sh --snapshot
   ```

3. **Config waehlen.** `config/config.linux-vuln.example.yaml` zeigt bereits auf
   `/dev/kvr-vuln` mit den ioctls `0x4b01` (slab-out-of-bounds Write) und
   `0x4b02` (use-after-free) und aktiviert KCOV-Coverage. Der Lauf findet die
   Bugs, das Bewertungsmodul klassifiziert sie (Grund/Art/Fehlereingabe), der
   Report bekommt den Abschnitt „Klassifizierung".

> Der Uebungstreiber ist **absichtlich verwundbar** – ausschliesslich in einer
> isolierten Wegwerf-VM laden, nie auf einem produktiven oder gar dem Host-Kernel.

## Linux-Target

`targets/linux.py` ist real implementiert (Ausfuehrung nur unter Linux, am
besten in einer isolierten VM):

- **ioctl** – `ioctl(2)` gegen `target.linux.device`; request-Code aus
  `ioctl_requests` oder den ersten 4 Payload-Bytes, Rest = Argumentpuffer.
- **syscall** – nur Nummern aus `target.linux.allowed_syscalls` (Pflicht-Positivliste).
- **procfs** – schreibt den Payload in einen `/proc`-/`/sys`-Pfad.

Crash-Erkennung ueber `/dev/kmsg` (KASAN/BUG/Oops/Panic; meist root noetig),
plus SIGALRM-Timeout pro Testfall. Beispiel (in der VM):

```bash
# config/config.yaml: interface=ioctl, device=/dev/<treiber>
sudo kvr fuzz --os linux --iterations 100000
```

## Coverage-gefuehrtes Fuzzing (KCOV)

Ist `fuzzing.coverage` aktiv, misst das Linux-Target die vom Testfall
durchlaufenen Kernel-Program-Counter ueber `/sys/kernel/debug/kcov`
(`targets/_kcov.py`). Eingaben, die **neue** Coverage ausloesen, nimmt die Engine
in den Korpus auf und mutiert sie weiter – ein AFL-aehnlicher Feedback-Loop
statt blindem Zufall.

Voraussetzungen: Kernel mit `CONFIG_KCOV=y`, gemountetes `debugfs`, root. Fehlt
KCOV, laeuft das Fuzzing ohne Coverage weiter (Warnung im Log).

```bash
sudo kvr fuzz --os linux --coverage --iterations 1000000
# -> "... Coverage=1234 PCs (56 Funde) ..."
```

## Windows-Target

`targets/windows.py` ist real implementiert (Ausfuehrung nur unter Windows, am
besten in einer isolierten VM mit Kernel-Debugger):

- **ioctl** – `DeviceIoControl` gegen `target.windows.driver_symlink`
  (`\\.\MyDriver`); Code aus `ioctl_codes` oder den ersten 4 Payload-Bytes.
- **syscall** – `Nt*`-Funktionen aus `ntdll`, nur aus `allowed_syscalls`
  (Pflicht-Positivliste), mit gefuzzten Argumenten.

Anomalie-Erkennung: Hang pro Testfall ueber Thread-Timeout (Driver-Deadlock/DoS)
und Bugcheck ueber neue Minidumps in `C:\Windows\Minidump`. Fuer zuverlaessige
Live-Erkennung in einer VM mit angehaengtem WinDbg/KD fuzzen.

```powershell
# config/config.yaml: interface=ioctl, driver_symlink="\\.\MyDriver"
# als Administrator in der VM:
kvr fuzz --os windows --iterations 100000
```

**Windows-Coverage** (kein KCOV-Pendant): ueber externe Tracer, konfiguriert via
`target.windows.coverage_backend`:

- `winafl` – kvr liest **DynamoRIO/drcov**-Dateien aus `coverage_dir` ein
  (`_winafl.py` parst die Basic-Block-Tabelle, optional auf `coverage_module`
  gefiltert) und nutzt sie wie KCOV fuer die Korpus-Priorisierung.
- `kafl` – Intel-PT-Tracing im Hypervisor (extern); kvr uebernimmt Seeds/Triage.

Setup des Harness (drrun/WinAFL-Kommandozeilen, kAFL-Hinweise):
`virtualisation/scripts/winafl-harness.md`.

## Struktur-bewusste Mutation, Korpus & Demo

- **Mutation** (`fuzzing/mutator.py`): neben Byte-Mutationen auch interessante
  Ganzzahlen an ausgerichteten Offsets und das Einstreuen von
  **Dictionary**-Tokens (`fuzzing/dictionary.py`). Targets liefern Tokens
  (z.B. bekannte IOCTL-Codes); zusaetzlich `fuzzing.dict_path` fuer eine Datei.
- **Korpus** (`fuzzing/scheduler.py`): Eingaben, die *seltene* Coverage abdecken,
  werden bevorzugt mutiert; `kvr minimize` reduziert den Korpus ueber Set-Cover
  auf eine coverage-aequivalente Teilmenge (nutzt `.cov`-Sidecars).
- **Demo** (`targets/demo.py`): ein in Python simulierter verwundbarer Treiber
  mit eingebautem Bug. `kvr fuzz --os demo` findet ihn coverage-gefuehrt – so
  ist die gesamte Kette (Mutation → Crash → Triage → Report) ohne VM
  nachweisbar (siehe E2E-Test `tests/test_e2e_demo.py`).

## Roadmap / naechste Schritte

- Optional: Anbindung bestehender Fuzzer (syzkaller, kAFL) statt Eigenimplementierung.
- `virtualisation/`: ein KASAN/KCOV-instrumentiertes Gast-Image automatisch
  bauen (aktuell vom Nutzer bereitzustellen) und optional preseed/autoinstall
  fuer netinst-ISOs (statt Cloud-Image).
- WinAFL-Mutationsschleife direkt treiben (persistent mode) statt nur drcov zu
  ingestieren; kAFL-Setup automatisieren.

Erledigt: `virtualisation/` erkennt die Hypervisoren des Hosts (KVM/VirtualBox/
VMware/vSphere), provisioniert per **cloud-init** (NoCloud-Seed-ISO), fuehrt
`kvr` in einer VM aus (demo-first, oder `--os linux` mit `sudo` + Treiber-Setup)
und holt die Ergebnisse zurueck; optional Snapshot vor dem Fuzzing (`--snapshot`).
Siehe `python -m virtualisation.main --help`.

Erledigt: `triage/analyzer.py` dedupliziert ueber **Stack-Hashing** (die obersten
Funktionssymbole statt der ganzen Ausgabe) und liefert eine `!exploitable`-aehnliche
**Exploitability-Einstufung** (EXPLOITABLE / PROBABLY_EXPLOITABLE /
PROBABLY_NOT_EXPLOITABLE / UNKNOWN), die in Triage-Tabelle und Report erscheint.

Erledigt: `triage/classifier.py` ist das **Bewertungsmodul** – es stuft jeden
Crash mehrachsig ein:

- **Grund** (Bug-Klasse): `use-after-free`, `slab-/global-/stack-out-of-bounds`,
  `double-free`, `null-ptr-deref`, `general-protection-fault`, `kernel-bug`,
  `hung-task`/`soft-lockup`/`rcu-stall`, `undefined-behavior` (UBSAN) u.a.
- **Art**: Mechanismus (`sanitizer-report` | `kernel-assertion` | `cpu-exception`
  | `hang`), Zugriff (`read`/`write`/`exec`) + Groesse, Speicherregion
  (`slab`/`stack`/`global`/`null-page`), fehlerverursachende Funktion.
- **Fehlereingabe**: Groesse, Shannon-Entropie, Anteil druckbarer Bytes,
  laengster Byte-Run, 4-Byte-Selektor, Heuristik „strukturiert".

Die Bewertung haengt an jedem Crash (`analyze()`), erscheint im Report unter
„Klassifizierung" und in der `kvr triage`-Tabelle (Spalten Grund/Art);
`kvr triage --json` exportiert alles maschinenlesbar.

Erledigt: **Restore-Schleife** (`--restore-rounds N`) setzt die VM nach jeder
Fuzzing-Runde auf den `pre-fuzz`-Snapshot zurueck (sauberer Kernelzustand nach
einem Crash) und spielt den gesammelten Korpus erneut ein; der Snapshot wird
nach der kvr-Installation gezogen, sodass das Zuruecksetzen kvr/Treiber behaelt.

Erledigt: **Windows-Coverage** ueber `target.windows.coverage_backend=winafl` –
`targets/_winafl.py` liest DynamoRIO/drcov-Dateien (Basic-Block-Tabelle, optional
auf ein Modul gefiltert) und speist sie wie KCOV in den coverage-gefuehrten Loop;
`kafl` (Intel PT) ist als externer Pfad vorgesehen. Harness-Runbook:
`virtualisation/scripts/winafl-harness.md`.
