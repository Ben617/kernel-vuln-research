"""Windows-Coverage ueber WinAFL/DynamoRIO (drcov) – Gegenstueck zu ``_kcov.py``.

Unter Windows gibt es kein KCOV. Coverage kommt hier von externen Tracern:

* **WinAFL** (DynamoRIO oder Intel PT): instrumentiert das Harness, das per
  ``DeviceIoControl`` gegen den Zieltreiber geht. Mit DynamoRIOs ``drcov``-Tool
  faellt pro Lauf eine Coverage-Datei an (Basic-Block-Liste).
* **kAFL** (Intel PT ueber KVM): hypervisor-basiert, traced den ganzen Gast
  inkl. Kernel – andere Architektur, hier nur dokumentiert (s. README).

Dieses Modul liest das **drcov**-Format (DynamoRIO) ein und liefert – wie
``KcovTracer.collect()`` – eine Menge erfasster Codepunkte (hier
Basic-Blocks als ``(module_id, offset)``), damit kvr denselben
coverage-gefuehrten Loop auch unter Windows nutzen kann.

drcov-Aufbau (Version 2): ASCII-Kopf (``DRCOV VERSION``, ``Module Table``),
dann ``BB Table: N bbs`` gefolgt von N binaeren Eintraegen à 8 Byte:
``uint32 start`` (Offset ab Modulbasis), ``uint16 size``, ``uint16 module_id``.
"""

from __future__ import annotations

import logging
import re
import struct
from pathlib import Path

log = logging.getLogger("kvr.winafl")

_BB_ENTRY = struct.Struct("<IHH")  # start, size, module_id
_BB_HEADER_RE = re.compile(rb"BB Table:\s*(\d+)\s*bbs", re.IGNORECASE)
# Modultabelle (drcov v2): "  <id>, <base>, <end>, <entry>, [... ,] <path>"
_MOD_ROW_RE = re.compile(r"^\s*(\d+),\s*(?:0x[0-9a-fA-F]+|\d+)")


def parse_module_table(header_text: str) -> dict[int, str]:
    """Modul-ID -> Pfad aus dem ASCII-Kopf einer drcov-Datei lesen."""
    modules: dict[int, str] = {}
    in_table = False
    for line in header_text.splitlines():
        if line.startswith("Module Table"):
            in_table = True
            continue
        if not in_table:
            continue
        if line.startswith("BB Table") or line.startswith("Columns"):
            if line.startswith("BB Table"):
                break
            continue
        m = _MOD_ROW_RE.match(line)
        if m:
            modules[int(m.group(1))] = line.split(",")[-1].strip()
    return modules


def module_ids_for(modules: dict[int, str], name: str) -> set[int]:
    """IDs aller Module, deren Pfad ``name`` enthaelt (case-insensitive)."""
    low = name.lower()
    return {mid for mid, path in modules.items() if low in path.lower()}


def parse_drcov(data: bytes, keep_modules: set[int] | None = None) -> frozenset[tuple[int, int]]:
    """Basic-Blocks aus drcov-Daten als ``(module_id, offset)`` extrahieren.

    ``keep_modules`` filtert optional auf bestimmte Modul-IDs (z.B. nur den
    Zieltreiber). Robust gegen abgeschnittene/fehlerhafte Tabellen.
    """
    m = _BB_HEADER_RE.search(data)
    if not m:
        return frozenset()
    count = int(m.group(1))
    # Binaerteil beginnt nach dem Zeilenumbruch hinter "BB Table: N bbs".
    nl = data.find(b"\n", m.end())
    if nl < 0:
        return frozenset()
    body = data[nl + 1:]
    avail = min(count, len(body) // _BB_ENTRY.size)
    blocks: set[tuple[int, int]] = set()
    for i in range(avail):
        start, _size, mod_id = _BB_ENTRY.unpack_from(body, i * _BB_ENTRY.size)
        if keep_modules is None or mod_id in keep_modules:
            blocks.add((mod_id, start))
    return frozenset(blocks)


class DrcovCoverage:
    """Liest die jeweils neueste drcov-Datei eines Verzeichnisses.

    Analog zu ``KcovTracer``: ``collect()`` liefert die vom letzten Testfall
    erfassten Basic-Blocks. Voraussetzung ist ein Harness (WinAFL/drrun mit
    ``-t drcov``), das pro Testfall eine neue ``*.log`` schreibt.
    """

    def __init__(self, directory: str, target_module: str | None = None) -> None:
        self.dir = Path(directory)
        self.target_module = target_module
        self._last_seen: str | None = None

    def _latest(self) -> Path | None:
        try:
            logs = sorted(self.dir.glob("*.log"), key=lambda p: p.stat().st_mtime)
        except OSError:
            return None
        return logs[-1] if logs else None

    def collect(self) -> frozenset[tuple[int, int]] | None:
        """Coverage der neuesten drcov-Datei; None, wenn keine neue vorliegt."""
        latest = self._latest()
        if latest is None or latest.name == self._last_seen:
            return None
        self._last_seen = latest.name
        try:
            data = latest.read_bytes()
        except OSError:
            return None
        keep = None
        if self.target_module:
            modules = parse_module_table(data.split(b"BB Table")[0].decode("utf-8", "replace"))
            keep = module_ids_for(modules, self.target_module) or None
        return parse_drcov(data, keep_modules=keep)
