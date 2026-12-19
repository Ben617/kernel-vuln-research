"""Konfiguration laden und validieren.

Die Konfiguration wird aus einer YAML-Datei gelesen und mit pydantic-Modellen
validiert, sodass Tippfehler/fehlende Felder frueh auffallen.
"""

from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field, model_validator


class EngagementConfig(BaseModel):
    """Dokumentiert, gegen welchen (autorisierten) Scope getestet wird."""

    name: str = "local-lab"
    authorization: str = "eigene VM / Testlabor"
    scope_notes: str = ""


class PathsConfig(BaseModel):
    workdir: str = "workdir"
    corpus: str = "corpus"
    crashes: str = "crashes"
    reports: str = "reports/out"


class LoggingConfig(BaseModel):
    level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    file: str | None = "kvr.log"


class LinuxTargetConfig(BaseModel):
    interface: Literal["syscall", "ioctl", "procfs"] = "syscall"
    # Geraete-/procfs-Pfad fuer interface=ioctl bzw. interface=procfs.
    device: str | None = None
    # Optionale Positivliste von ioctl-request-Codes. Leer = Code aus den ersten
    # 4 Payload-Bytes ableiten.
    ioctl_requests: list[int] = Field(default_factory=list)
    # PFLICHT fuer interface=syscall: erlaubte Syscall-Nummern. Aus Sicherheits-
    # gruenden werden niemals beliebige Syscalls gefeuert.
    allowed_syscalls: list[int] = Field(default_factory=list)
    # Crash-Erkennung ueber /dev/kmsg (KASAN/BUG/Oops ...). Braucht i.d.R. root.
    kmsg: bool = True
    # Wie das ioctl-Argument uebergeben wird (nur interface=ioctl):
    #   inline   = die Fuzz-Bytes sind DIREKT der ioctl-Puffer (passt zu Treibern
    #              wie kvr_vuln, die copy_from_user(arg, len) machen).
    #   indirect = kvr legt die Fuzz-Bytes in einen eigenen User-Puffer und
    #              uebergibt ein Deskriptor-Struct (Zeiger + Laenge), wie es
    #              Windows-artige IOCTL-Treiber auf Linux erwarten (z.B. HEVD,
    #              das ein {input_ptr, input_len, output_ptr, output_len}-Struct
    #              liest und input_ptr als User-Pointer dereferenziert).
    ioctl_arg: Literal["inline", "indirect"] = "inline"
    # Feldreihenfolge des Deskriptor-Structs fuer ioctl_arg=indirect. Jedes Feld
    # ist 8 Byte (64-bit, little-endian). Erlaubt:
    #   in_ptr  = Adresse des Eingabepuffers (mit den Fuzz-Bytes)
    #   in_len  = Laenge des Eingabepuffers
    #   out_ptr = Adresse eines Ausgabe-Scratch-Puffers
    #   out_len = Groesse des Ausgabepuffers (= ioctl_out_size)
    #   pad     = acht Null-Bytes (Platzhalter/reserviertes Feld)
    # HEVD-Linux z.B.: [in_ptr, in_len, out_ptr, out_len].
    ioctl_struct: list[Literal["in_ptr", "in_len", "out_ptr", "out_len", "pad"]] = Field(
        default_factory=list
    )
    # Groesse des Ausgabe-Scratch-Puffers fuer ioctl_arg=indirect.
    ioctl_out_size: int = 4096

    @model_validator(mode="after")
    def _check_indirect(self) -> LinuxTargetConfig:
        if self.ioctl_arg == "indirect" and not self.ioctl_struct:
            raise ValueError(
                "ioctl_arg=indirect erfordert 'ioctl_struct' (Feldreihenfolge des "
                "Deskriptor-Structs, z.B. [in_ptr, in_len, out_ptr, out_len])."
            )
        return self


class WindowsTargetConfig(BaseModel):
    interface: Literal["ioctl", "syscall"] = "ioctl"
    # Geraete-Symlink fuer interface=ioctl, z.B. \\.\MyDriver
    driver_symlink: str | None = None
    # Optionale Positivliste von IOCTL-Codes. Leer = Code aus den ersten 4
    # Payload-Bytes ableiten, Rest = Eingabepuffer.
    ioctl_codes: list[int] = Field(default_factory=list)
    out_size: int = 4096  # Groesse des DeviceIoControl-Ausgabepuffers
    # PFLICHT fuer interface=syscall: erlaubte ntdll-Nt*-Funktionsnamen.
    allowed_syscalls: list[str] = Field(default_factory=list)
    # Crash-Erkennung ueber neue Minidumps (Bugcheck).
    minidump_dir: str = "C:/Windows/Minidump"
    watch_minidumps: bool = True
    # Coverage-Quelle (kein KCOV unter Windows):
    #   none   = keine Coverage
    #   winafl = DynamoRIO/drcov-Dateien aus coverage_dir einlesen
    #   kafl   = Intel PT via kAFL (extern; hier nur dokumentiert)
    coverage_backend: Literal["none", "winafl", "kafl"] = "none"
    # Verzeichnis, in das das Harness (WinAFL/drrun -t drcov) pro Testfall eine
    # drcov-*.log schreibt.
    coverage_dir: str = "coverage"
    # Optionaler Modulname (Teilstring), auf den die Coverage gefiltert wird,
    # z.B. der Zieltreiber "mydriver.sys". Leer = alle Module.
    coverage_module: str | None = None


class TargetConfig(BaseModel):
    os: Literal["linux", "windows"] = "linux"
    linux: LinuxTargetConfig = Field(default_factory=LinuxTargetConfig)
    windows: WindowsTargetConfig = Field(default_factory=WindowsTargetConfig)


class FieldSpec(BaseModel):
    """Ein Feld eines optionalen Eingabe-Layouts (fuer feldbewusste Mutation).

    Mit einem Layout zerlegt der Mutator die Eingabe in typisierte Felder und
    mutiert gezielt einzelne Felder, statt nur Bytes zu kippen. So bleiben z.B.
    Laengenfelder konsistent und Integer-Felder bekommen sinnvolle Grenzwerte.
    """

    # type:
    #   u8/u16/u32/u64 = Integer-Feld fester Breite (little-endian)
    #   len            = Integer-Feld, dessen Wert die Laenge des bytes-Feldes
    #                    'of' abbildet (Breite = width); wird konsistent gehalten
    #   bytes          = Blob; feste Groesse 'size' ODER variabel (size=None,
    #                    genau ein solches Feld je Layout erlaubt)
    type: Literal["u8", "u16", "u32", "u64", "len", "bytes"]
    name: str | None = None
    size: int | None = None  # nur bytes: feste Groesse; None = variables Feld
    of: str | None = None  # nur len: Name des gemessenen bytes-Feldes
    width: Literal[1, 2, 4, 8] = 4  # nur len: Byte-Breite des Laengenfeldes


class FuzzingConfig(BaseModel):
    seed: int = 0
    iterations: int = 10_000
    timeout_s: float = 5.0
    max_input_size: int = 4096
    # Coverage-gefuehrtes Fuzzing ueber KCOV (nur Linux, root). Eingaben mit
    # neuer Kernel-Coverage werden in den Korpus aufgenommen.
    coverage: bool = False
    kcov_size: int = 64 << 10  # Anzahl PC-Eintraege im KCOV-Puffer
    # KCOV-Coverage auf den Adressbereich EINES Moduls beschraenken (Subsystem-
    # Isolation), damit das Feedback nicht im uebrigen Kernel verwaessert. Name
    # wie in /proc/modules bzw. /sys/module/<name> (z.B. "hevd"). Leer/None =
    # ganzer Kernel. Ist das Modul nicht geladen, wird nicht gefiltert.
    kcov_filter_module: str | None = None
    # Optionale Dictionary-Datei (ein Token je Zeile) fuer struktur-bewusste Mutation.
    dict_path: str | None = None
    # Optionales Verzeichnis mit Start-Eingaben (``*.bin``), die beim Start in den
    # Korpus aufgenommen werden (zusaetzlich zu den Target-Seeds). Fuer von Hand
    # gebaute, gueltige Aufrufe je Ziel (z.B. seeds/hevd/). Wird – anders als der
    # Laufzeit-Korpus – versioniert und in die VM mitgeliefert.
    seed_dir: str | None = None
    # Optionales Eingabe-Layout fuer feldbewusste Mutation. Leer = generische
    # Byte-Mutation (wie bisher).
    structure: list[FieldSpec] = Field(default_factory=list)

    @model_validator(mode="after")
    def _check_structure(self) -> FuzzingConfig:
        if self.structure:
            from kvr.fuzzing.structure import FieldLayout

            # Baut das Layout einmal -> validiert Feldtypen, Namen und
            # len/of-Referenzen frueh (wirft ValueError bei Fehlern).
            FieldLayout.from_specs(self.structure)
        return self


class TriageConfig(BaseModel):
    dedup: bool = True
    min_severity: Literal["low", "medium", "high", "critical"] = "low"


class Config(BaseModel):
    """Vollstaendige Projekt-Konfiguration."""

    engagement: EngagementConfig = Field(default_factory=EngagementConfig)
    paths: PathsConfig = Field(default_factory=PathsConfig)
    logging: LoggingConfig = Field(default_factory=LoggingConfig)
    target: TargetConfig = Field(default_factory=TargetConfig)
    fuzzing: FuzzingConfig = Field(default_factory=FuzzingConfig)
    triage: TriageConfig = Field(default_factory=TriageConfig)


DEFAULT_CONFIG_PATHS = (
    Path("config/config.yaml"),
    Path("config/config.example.yaml"),
)


def load_config(path: Path | None = None) -> Config:
    """Konfiguration laden.

    Reihenfolge: explizit uebergebener Pfad → config/config.yaml →
    config/config.example.yaml → eingebaute Defaults.
    """
    candidates = [path] if path else list(DEFAULT_CONFIG_PATHS)
    for candidate in candidates:
        if candidate and candidate.is_file():
            raw = yaml.safe_load(candidate.read_text(encoding="utf-8")) or {}
            return Config.model_validate(raw)
    # Keine Datei gefunden -> Defaults.
    return Config()
