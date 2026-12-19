"""Recon ueber Treiber-Quellen: Text/Dateien -> :class:`ReconResult`.

Fuehrt die Bausteine zusammen: ``#define``s sammeln, Struct-Groessen bestimmen,
``_IO*``-Makros aufloesen, Geraete-Knoten und Deskriptor-Struct erkennen und
daraus ein Mutator-Layout ableiten. Reine Lese-Analyse (nichts wird ausgefuehrt).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from kvr.recon.cstruct import descriptor_struct, parse_struct, struct_sizes, to_field_specs
from kvr.recon.heuristics import Finding, scan_heuristics
from kvr.recon.ioctl import (
    CtlCodeSpec,
    IoctlSpec,
    parse_ctl_code_macros,
    parse_ioctl_macros,
)

_SOURCE_SUFFIXES = {".h", ".c", ".hpp", ".cc", ".cpp"}

# Einfache (objekt-artige) #defines: NAME WERT (keine Funktionsmakros NAME(...)).
_DEFINE_RE = re.compile(r"^[ \t]*#[ \t]*define[ \t]+(\w+)[ \t]+(.+?)[ \t]*$", re.MULTILINE)

# Geraete-Knoten-Kandidaten.
_DEV_PATTERNS = (
    re.compile(r'"(/dev/[\w./-]+)"'),
    re.compile(r'\.name\s*=\s*"([\w./-]+)"'),
    re.compile(r'#\s*define\s+\w*DEVICE\w*\s+"([\w./-]+)"'),
    re.compile(r'#\s*define\s+\w*NAME\w*\s+"([\w./-]+)"'),
)


@dataclass
class ReconResult:
    """Aus den Quellen abgeleitete Angriffsflaeche eines Ziels."""

    os: str = "linux"  # linux | windows (steuert das Config-Fragment)
    device: str | None = None
    ioctls: list[IoctlSpec] = field(default_factory=list)
    win_ioctls: list[CtlCodeSpec] = field(default_factory=list)  # Windows-CTL_CODEs
    driver_symlink: str | None = None  # Windows-Geraete-Symlink (\\.\Name)
    descriptor: list[str] = field(default_factory=list)  # ioctl_struct-Vokabel
    field_specs: list[dict[str, object]] = field(default_factory=list)  # Mutator-Layout
    defines: dict[str, str] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)  # Heuristik-Zeiger
    notes: list[str] = field(default_factory=list)

    @property
    def codes(self) -> list[int]:
        if self.os == "windows":
            return [i.code for i in self.win_ioctls]
        return [i.code for i in self.ioctls]


def _collect_defines(text: str) -> dict[str, str]:
    defines: dict[str, str] = {}
    for m in _DEFINE_RE.finditer(text):
        name, value = m.group(1), m.group(2).strip()
        # Funktionsmakros ueberspringen (NAME(...) ... ) – hier nur Werte.
        if name.endswith("(") or value.startswith("_IO"):
            continue
        # Zeilenend-Kommentare kappen.
        value = re.sub(r"/\*.*?\*/", "", value).strip()
        value = re.sub(r"//.*$", "", value).strip()
        if value:
            defines[name] = value
    return defines


def _detect_device(text: str) -> str | None:
    for pat in _DEV_PATTERNS:
        m = pat.search(text)
        if m:
            name = m.group(1)
            return name if name.startswith("/dev/") else f"/dev/{name}"
    return None


# Windows-Geraete-Symlink: der Treiber legt ein Device + Symbolic Link an
# (``\Device\Name`` / ``\DosDevices\Name`` / ``\??\Name``), den der Userspace als
# ``\\.\Name`` oeffnet. In C-Quellen sind die Backslashes verdoppelt; wir
# tolerieren eine oder mehrere, und erkennen auch die direkte ``\\.\Name``-Form.
_WIN_SYMLINK_PATTERNS = (
    re.compile(r"\\+\s*(?:DosDevices|\?\?|Device)\s*\\+(\w+)"),
    re.compile(r"\\+\.\\+(\w+)"),
)


def _detect_win_symlink(text: str) -> str | None:
    for pat in _WIN_SYMLINK_PATTERNS:
        m = pat.search(text)
        if m:
            return rf"\\.\{m.group(1)}"
    return None


def _recon_windows(text: str, defines: dict[str, str],
                   win_ioctls: list[CtlCodeSpec]) -> ReconResult:
    """Windows-Zweig: CTL_CODEs + Geraete-Symlink -> ``target.windows``."""
    result = ReconResult(
        os="windows", win_ioctls=win_ioctls, defines=defines,
        driver_symlink=_detect_win_symlink(text),
        findings=scan_heuristics(text),
    )
    if not result.driver_symlink:
        result.notes.append(
            "Kein Geraete-Symlink (\\\\.\\Name) erkannt -> driver_symlink von Hand "
            "setzen."
        )
    methods = {s.method_name for s in win_ioctls}
    result.notes.append(
        f"{len(win_ioctls)} CTL_CODE(s) aufgeloest (Methoden: "
        f"{', '.join(sorted(methods))})."
    )
    return result


def recon_text(text: str) -> ReconResult:
    """Angriffsflaeche aus bereits zusammengefuegtem Quelltext ableiten.

    Das Ziel-OS wird am Makro-Dialekt erkannt: ``CTL_CODE(...)`` -> Windows,
    sonst der Linux-``_IO*``-Pfad.
    """
    defines = _collect_defines(text)
    win_ioctls = parse_ctl_code_macros(text, defines=defines)
    if win_ioctls:
        return _recon_windows(text, defines, win_ioctls)
    sizes = struct_sizes(text)
    ioctls = parse_ioctl_macros(text, defines=defines, sizes=sizes)
    result = ReconResult(
        device=_detect_device(text), ioctls=ioctls, defines=defines,
        findings=scan_heuristics(text),
    )

    if not ioctls:
        result.notes.append("Keine _IO*-Makros aufgeloest – device/Interface pruefen.")
        return result

    # Deskriptor-Struct = Argumenttyp der ioctls (haeufigster), falls vorhanden.
    arg_types = [i.arg_type for i in ioctls if i.arg_type]
    desc_fields = []
    if arg_types:
        top = max(set(arg_types), key=arg_types.count)
        desc_fields = parse_struct(text, top)

    if desc_fields:
        result.descriptor = descriptor_struct(desc_fields)
        if result.descriptor:
            # Zeiger-Deskriptor -> indirekter Modus; die Nutzlast (hinter in_ptr)
            # ist ein roher Puffer -> generische/variable Byte-Mutation.
            result.notes.append(
                "Deskriptor-Struct erkannt -> ioctl_arg=indirect; Eingabepuffer "
                "ist roh (kein Mutator-Layout noetig)."
            )
        else:
            # Flaches Eingabe-Struct -> feldbewusstes Mutator-Layout ableiten.
            result.field_specs = to_field_specs(desc_fields)
            if result.field_specs:
                result.notes.append(
                    "Flaches Eingabe-Struct -> fuzzing.structure-Layout fuer den "
                    "feldbewussten Mutator abgeleitet."
                )
    else:
        result.notes.append(
            "Kein Deskriptor-/Eingabe-Struct gefunden -> inline-Modus, generische "
            "Byte-Mutation."
        )
    return result


def _iter_source_files(paths: list[Path]) -> list[Path]:
    files: list[Path] = []
    for p in paths:
        if p.is_dir():
            files += sorted(
                f for f in p.rglob("*") if f.suffix.lower() in _SOURCE_SUFFIXES
            )
        elif p.is_file():
            files.append(p)
    return files


def recon_sources(paths: list[str | Path]) -> ReconResult:
    """Quelldateien/-verzeichnisse einlesen und als Ganzes analysieren.

    Verzeichnisse werden rekursiv nach ``.h/.c/...`` durchsucht. Alle Dateien
    werden zu einem Text verbunden (Querbezuege Makro <-> Struct bleiben so
    aufloesbar) und ueber :func:`recon_text` ausgewertet.
    """
    files = _iter_source_files([Path(p) for p in paths])
    text = "\n".join(
        f.read_text(encoding="utf-8", errors="replace") for f in files
    )
    result = recon_text(text)
    if not files:
        result.notes.insert(0, "Keine Quelldateien gefunden.")
    return result
