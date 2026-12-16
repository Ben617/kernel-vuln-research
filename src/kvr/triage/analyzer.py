"""Crash-Analyse: Deduplizierung und Severity-Einstufung.

Die aktuelle Heuristik ist bewusst einfach und gut dokumentiert, damit sie
spaeter durch echte Verfahren ersetzt werden kann:

* **Dedup**: Hash ueber eine normalisierte Fehlersignatur (z.B. oberste
  Stack-Frames aus KASAN/Bugcheck-Ausgabe). Hier vorerst ueber die Ausgabe.
* **Severity**: Schluesselwort-Matching (write-after-free > read, double-free,
  GPF, NULL-deref ...). Platzhalter fuer eine spaetere Exploitability-Analyse.
"""

from __future__ import annotations

import hashlib
import logging
import re
from pathlib import Path

from kvr.triage.crash import Crash

log = logging.getLogger("kvr.triage")

# Grobe Einstufung anhand von Schluesselwoertern in der Kernel-Ausgabe.
_SEVERITY_RULES: list[tuple[str, str]] = [
    (r"use[- ]after[- ]free|double[- ]free|write of size", "critical"),
    (r"out[- ]of[- ]bounds|stack[- ]overflow|heap[- ]overflow", "high"),
    (r"general protection fault|gpf|invalid opcode|bug_on|bugcheck", "high"),
    (r"null[- ]?(ptr|pointer) deref", "medium"),
    (r"warning|info|soft lockup", "low"),
]


def classify_severity(text: str) -> str:
    low = text.lower()
    for pattern, severity in _SEVERITY_RULES:
        if re.search(pattern, low):
            return severity
    return "unknown"


def _signature(crash: Crash) -> str:
    """Normalisierte Signatur fuer die Deduplizierung."""
    # Adressen/Hex-Werte entfernen, damit gleiche Bugs denselben Hash bekommen.
    norm = re.sub(r"0x[0-9a-fA-F]+", "0xADDR", crash.output.lower())
    norm = re.sub(r"\d{3,}", "N", norm)
    return f"{crash.os}|{norm}"


def analyze(crash: Crash) -> Crash:
    """Einen einzelnen Crash einstufen (setzt severity + dedup_hash)."""
    crash.severity = classify_severity(crash.output)
    crash.dedup_hash = hashlib.sha1(_signature(crash).encode()).hexdigest()[:16]
    return crash


_SEVERITY_ORDER = {"unknown": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def triage_dir(crashes_dir: Path, dedup: bool = True, min_severity: str = "low") -> list[Crash]:
    """Alle Crashes eines Verzeichnisses laden, analysieren und filtern."""
    crashes: list[Crash] = []
    seen: set[str] = set()
    threshold = _SEVERITY_ORDER.get(min_severity, 0)

    for meta in sorted(Path(crashes_dir).glob("*.json")):
        crash = analyze(Crash.from_meta_file(meta))

        if dedup and crash.dedup_hash in seen:
            log.debug("Duplikat uebersprungen: %s", crash.id)
            continue
        seen.add(crash.dedup_hash)

        if _SEVERITY_ORDER.get(crash.severity, 0) < threshold:
            continue

        crashes.append(crash)

    crashes.sort(key=lambda c: _SEVERITY_ORDER.get(c.severity, 0), reverse=True)
    return crashes
