# kvr – Kernel Vulnerability Research

Modulares Python-Grundgeruest fuer die **autorisierte** Suche nach Schwachstellen
in Linux- und Windows-Kerneln (Bug-Bounty / Responsible Disclosure / Research im
eigenen Labor).

Das Projekt liefert die **Infrastruktur** – Orchestrierung, Target-Abstraktion,
Fuzzing-Schleife, Crash-Triage und Report-Erzeugung. Die eigentliche Logik
(Mutatoren, Target-Anbindung, Severity-Regeln) ist als klar markierte Stubs
angelegt und wird schrittweise ausgefuellt.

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
│   ├── linux.py      #   Linux: syscall / ioctl / procfs  (Stub)
│   └── windows.py    #   Windows: ioctl / syscall          (Stub)
├── fuzzing/
│   ├── engine.py     # Fuzzing-Schleife (generieren → ausfuehren → beobachten)
│   ├── mutator.py    # Eingabe-Mutation (Stub)
│   └── corpus.py     # Korpus-/Seed-Verwaltung
├── triage/
│   ├── crash.py      # Crash-Datenmodell
│   └── analyzer.py   # Dedup + Severity-Einstufung (Stub)
└── reporting/
    └── report.py     # Markdown-Report fuer die Einreichung
```

## Installation

```powershell
cd D:\kernel-vuln-research
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

## Schnellstart

```powershell
# Konfiguration anlegen
copy config\config.example.yaml config\config.yaml

# Verfuegbare Ziele auflisten
kvr targets

# Trockenlauf der Fuzzing-Schleife (Stub-Target, keine echten Syscalls)
kvr fuzz --os linux --iterations 100 --dry-run

# Crash-Verzeichnis triagieren
kvr triage

# Report aus einem Crash erzeugen
kvr report --crash crashes\<id>.json
```

## Entwicklung

```powershell
pytest            # Tests
ruff check src    # Lint
mypy src          # Typpruefung
```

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

## Roadmap / naechste Schritte

- Coverage-gefuehrtes Fuzzing ueber KCOV (`/sys/kernel/debug/kcov`).
- `targets/windows.py`: `DeviceIoControl` via `ctypes`/`pywin32`, optional WinAFL/kAFL-Anbindung.
- `fuzzing/mutator.py`: struktur-bewusste Mutation, Grammatik/Dictionary-Support.
- `triage/analyzer.py`: Stack-Hashing, Exploitability-Heuristik (!exploitable-aehnlich).
- Optional: Anbindung bestehender Fuzzer (syzkaller, kAFL) statt Eigenimplementierung.
