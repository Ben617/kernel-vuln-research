"""Recon-Ergebnis -> Config-Fragment, Dictionary und Mutator-Layout.

Die Ausgaben sind direkt uebernehmbar: das YAML-Fragment in
``config/config.yaml`` (``target.linux`` + optional ``fuzzing.structure``), das
Dictionary nach ``dicts/<ziel>.txt`` (Format wie ``fuzzing/dictionary.py``).
"""

from __future__ import annotations

from kvr.recon.ioctl import parse_int
from kvr.recon.source import ReconResult

# Stabile Schluesselreihenfolge fuer ein FieldSpec-Flow-Mapping.
_FS_ORDER = ("type", "name", "size", "of", "width")


def _fieldspec_inline(fs: dict[str, object]) -> str:
    parts = [f"{k}: {fs[k]}" for k in _FS_ORDER if k in fs and fs[k] is not None]
    return "{" + ", ".join(parts) + "}"


def emit_config_fragment(result: ReconResult) -> str:
    """``target.linux``(+``fuzzing.structure``)-YAML-Fragment fuer die Config."""
    lines = [
        "# --- Recon-Ausgabe: nach config/config.yaml uebernehmen ---",
        "target:",
        "  os: linux",
        "  linux:",
        "    interface: ioctl",
    ]
    if result.device:
        lines.append(f"    device: {result.device}")
    if result.descriptor:
        lines.append("    ioctl_arg: indirect")
        lines.append(f"    ioctl_struct: [{', '.join(result.descriptor)}]")
    if result.ioctls:
        lines.append("    ioctl_requests:")
        for spec in result.ioctls:
            lines.append(
                f"      - 0x{spec.code:08X}   # {spec.name} "
                f"(nr={spec.nr}, size={spec.size})"
            )
    if result.field_specs:
        lines += ["fuzzing:", "  structure:"]
        for fs in result.field_specs:
            lines.append(f"    - {_fieldspec_inline(fs)}")
    for note in result.notes:
        lines.append(f"# Hinweis: {note}")
    return "\n".join(lines) + "\n"


def emit_dict(result: ReconResult) -> str:
    """Zielspezifisches Dictionary (bare Tokens, Kommentare auf eigenen Zeilen)."""
    lines = [
        "# Recon-Dictionary (automatisch abgeleitet).",
        "# Format: 0x.. (4-Byte-LE) | \"text\" | rohe Hex-Bytes.",
    ]
    seen: set[str] = set()

    def add(token: str) -> None:
        if token not in seen:
            seen.add(token)
            lines.append(token)

    if result.ioctls:
        lines += ["", "# ioctl-Request-Codes"]
        for spec in result.ioctls:
            add(f"0x{spec.code:08X}")
        lines += ["", "# Typ-Magic und Argument-Groessen"]
        add(f"0x{result.ioctls[0].type_magic:02X}")
        for size in sorted({s.size for s in result.ioctls if s.size}):
            add(f"0x{size:X}")

    numeric: list[str] = []
    for value in result.defines.values():
        val = parse_int(value, result.defines)
        if val is not None and 0 <= val <= 0xFFFFFFFF:
            numeric.append(f"0x{val:X}")
    if numeric:
        lines += ["", "# numerische #defines (Groessen/Magics)"]
        for token in numeric:
            add(token)
    return "\n".join(lines) + "\n"
