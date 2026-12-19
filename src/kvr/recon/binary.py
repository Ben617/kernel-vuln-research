"""Recon ohne Quellen: Angriffsflaeche aus einem kompilierten ``.ko`` ableiten.

Fuer Closed-Source-Ziele (Phase 3 in ``docs/static-analysis-plan.md``): keine
``_IO*``-Makros mehr, also werden die ioctl-Codes aus dem **Disassembly** des
Moduls gezogen (Immediate-Vergleiche im ioctl-Handler) und der Geraete-Knoten
aus den **Strings**. Alles nur lesend: das Modul wird disassembliert, nie
geladen.

Das Ergebnis ist ausdruecklich ein **heuristischer Vorschlag** – Immediates im
Code sind nicht immer ioctl-Codes, und ein gestripptes Modul liefert evtl.
nichts. Die reine Auswertung (Strings/Immediates -> Codes) ist testbar; das
Aufrufen von ``objdump`` ist eine duenne, injizierbare IO-Schicht.
"""

from __future__ import annotations

import re
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING

from kvr.recon.ioctl import IoctlSpec, decode_ioctl_code, looks_like_ioctl_code

if TYPE_CHECKING:
    from kvr.recon.source import ReconResult

# Immediate-Operand eines Vergleichs/Abzugs in AT&T-objdump-Syntax, z.B.
#   cmp    $0xc0206800,%esi   /   sub    $0xc0206800,%rax
_IMM_RE = re.compile(r"\b(?:cmp|sub)[a-z]*\s+\$0x([0-9a-fA-F]+)\b")

# Device-Knoten-Strings im Modul.
_DEV_RE = re.compile(r"/dev/[\w./-]+")

_MIN_STRING = 4


def extract_strings(raw: bytes, min_len: int = _MIN_STRING) -> list[str]:
    """Druckbare ASCII-Folgen (>= ``min_len``) aus Bytes ziehen (wie ``strings``).

    Reine Python-Implementierung – braucht kein externes Werkzeug.
    """
    out: list[str] = []
    current: list[str] = []
    for byte in raw:
        if 0x20 <= byte < 0x7F:
            current.append(chr(byte))
        else:
            if len(current) >= min_len:
                out.append("".join(current))
            current = []
    if len(current) >= min_len:
        out.append("".join(current))
    return out


def device_from_strings(strings: list[str]) -> str | None:
    """Geraete-Knoten aus den Modul-Strings (erste ``/dev/...``-Fundstelle)."""
    for s in strings:
        m = _DEV_RE.search(s)
        if m:
            return m.group(0)
    return None


def immediates_from_disasm(disasm: str) -> list[int]:
    """Immediate-Werte aus ``cmp``/``sub``-Zeilen eines objdump-Disassembly."""
    return [int(h, 16) for h in _IMM_RE.findall(disasm)]


def ioctl_codes_from_disasm(disasm: str) -> list[IoctlSpec]:
    """Plausible ioctl-Codes aus einem Disassembly dekodieren (dedupliziert)."""
    codes = sorted({v for v in immediates_from_disasm(disasm) if looks_like_ioctl_code(v)})
    return [decode_ioctl_code(c) for c in codes]


def _objdump(path: str) -> str:
    """``objdump -d`` best-effort aufrufen; bei Fehler leeren Text liefern.

    Das Modul wird nur disassembliert (nicht ausgefuehrt); der Pfad wird als
    Argument uebergeben, nicht aus seinem Verzeichnis heraus gestartet.
    """
    try:
        proc = subprocess.run(
            ["objdump", "-d", "--no-show-raw-insn", path],
            capture_output=True, text=True, timeout=60, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return proc.stdout or ""


def recon_binary(
    path: str | Path, *, disassemble: Callable[[str], str] | None = None
) -> ReconResult:
    """Ein ``.ko`` auswerten -> :class:`~kvr.recon.source.ReconResult`.

    ``disassemble(path) -> objdump-Text`` ist fuer Tests injizierbar (Default:
    ``objdump -d``). Strings liefern den Geraete-Knoten, das Disassembly die
    ioctl-Codes.
    """
    # Lazy-Import vermeidet einen Zyklus (source importiert ioctl/cstruct).
    from kvr.recon.source import ReconResult

    p = Path(path)
    raw = p.read_bytes()
    strings = extract_strings(raw)
    result = ReconResult(device=device_from_strings(strings))

    disasm = (disassemble or _objdump)(str(p))
    if disasm:
        result.ioctls = ioctl_codes_from_disasm(disasm)
    if not result.ioctls:
        result.notes.append(
            "Keine ioctl-Codes erkannt (objdump fehlt, Modul gestrippt oder "
            "Codes nicht als Immediate im Code)."
        )
    if result.device is None:
        result.notes.append("Kein /dev/-String gefunden – device von Hand setzen.")
    result.notes.append(
        "Binaer-Recon: Codes/Device sind HEURISTISCHE Vorschlaege – vor dem "
        "Fuzzing pruefen (Immediates sind nicht immer ioctl-Codes)."
    )
    return result
