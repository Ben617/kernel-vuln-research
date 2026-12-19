"""Crash-Analyse: Deduplizierung, Severity- und Exploitability-Einstufung.

Die Heuristiken sind bewusst einfach und gut dokumentiert, damit sie spaeter
durch echte Verfahren (Symbolisierung, Taint-Analyse) ersetzt werden koennen:

* **Dedup (Stack-Hashing)**: Aus der Kernel-Ausgabe werden die obersten
  Stack-Frames (Funktionssymbole) extrahiert und gehasht. Zwei Abstuerze mit
  demselben Aufrufpfad – aber unterschiedlichen Adressen/Zahlen – bekommen so
  denselben Hash. Fehlen Frames, wird auf eine normalisierte Gesamtsignatur
  zurueckgefallen.
* **Severity**: Schluesselwort-Matching (write-after-free > OOB > GPF > ...).
* **Exploitability**: grobe ``!exploitable``-aehnliche Einstufung in
  EXPLOITABLE / PROBABLY_EXPLOITABLE / PROBABLY_NOT_EXPLOITABLE / UNKNOWN.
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

# !exploitable-aehnliche Einstufung. Reihenfolge = Prioritaet (erste Regel gewinnt).
_EXPLOIT_RULES: list[tuple[str, str]] = [
    # Schreibender Speicherfehler oder direkte Kontrollfluss-Uebernahme.
    (
        r"use[- ]after[- ]free|double[- ]free|write of size|"
        r"out[- ]of[- ]bounds write|write-?what-?where|"
        r"corrupt(ed)? (stack|return address)|bad (rip|pc)|"
        r"control(led)? (flow|call|jump)",
        "EXPLOITABLE",
    ),
    # Speicherverletzung ohne klaren Schreibzugriff / Ausnahmen mit Potenzial.
    (
        r"out[- ]of[- ]bounds|read of size|heap[- ]overflow|stack[- ]overflow|"
        r"general protection fault|gpf|invalid opcode|bug_on|bugcheck",
        "PROBABLY_EXPLOITABLE",
    ),
    # Typischerweise nur DoS.
    (
        r"null[- ]?(ptr|pointer) deref|divide[- ]by[- ]zero|division by zero|"
        r"soft lockup|hung task|deadlock|timeout|warning",
        "PROBABLY_NOT_EXPLOITABLE",
    ),
]

# Muster fuer Stack-Frames in Kernel-/Bugcheck-Ausgaben. In Textreihenfolge
# ausgewertet, damit die Signatur dem Aufrufpfad von oben nach unten folgt.
_FRAME_RE = re.compile(
    r"\bin\s+([A-Za-z_]\w*)"            # "... in demo_ioctl_handler"
    r"|([A-Za-z_]\w*![A-Za-z_][\w:]*)"  # Windows: "mydriver!DispatchIoctl"
    r"|([A-Za-z_]\w*)\+0x[0-9a-fA-F]+"  # "demo_ioctl_handler+0x1a/0x30" / RIP-Zeile
)


def classify_severity(text: str) -> str:
    low = text.lower()
    for pattern, severity in _SEVERITY_RULES:
        if re.search(pattern, low):
            return severity
    return "unknown"


def classify_exploitability(text: str) -> str:
    """Grobe Exploitability-Heuristik (``!exploitable``-aehnlich)."""
    low = text.lower()
    for pattern, verdict in _EXPLOIT_RULES:
        if re.search(pattern, low):
            return verdict
    return "UNKNOWN"


# Woerter, die nach "in ..." in Sanitizer-Prosa stehen, aber keine Frames sind,
# z.B. KASAN "... user-memory-access in range [0x..]".
_FRAME_STOPWORDS = {"range", "size", "the", "task", "addr", "section", "cache", "kernel"}


def extract_frames(text: str, limit: int = 5) -> list[str]:
    """Die obersten Stack-Frame-Symbole aus der Ausgabe lesen (dedupliziert)."""
    frames: list[str] = []
    for m in _FRAME_RE.finditer(text):
        sym = (m.group(1) or m.group(2) or m.group(3) or "").lower()
        # group(1) ist das lose "in <wort>" ohne +0x-Offset -> Prosa ausfiltern.
        if m.group(1) and sym in _FRAME_STOPWORDS:
            continue
        if sym and sym not in frames:
            frames.append(sym)
            if len(frames) >= limit:
                break
    return frames


def _signature(crash: Crash) -> str:
    """Normalisierte Signatur fuer die Deduplizierung (Stack-Hashing).

    Bevorzugt die obersten Stack-Frames; ohne erkennbare Frames wird die ganze
    Ausgabe normalisiert (Adressen/grosse Zahlen entfernt), damit gleiche Bugs
    denselben Hash bekommen.
    """
    frames = extract_frames(crash.output)
    if frames:
        basis = "frames:" + "|".join(frames)
    else:
        norm = re.sub(r"0x[0-9a-fA-F]+", "0xADDR", crash.output.lower())
        norm = re.sub(r"\d{3,}", "N", norm)
        basis = "raw:" + norm
    return f"{crash.os}|{basis}"


def analyze(crash: Crash) -> Crash:
    """Einen einzelnen Crash einstufen (severity + exploitability + dedup_hash).

    Haengt zusaetzlich die mehrachsige Bewertung (Grund/Art/Fehlereingabe) des
    ``classifier``-Moduls an. Der Import ist lazy, um einen Zirkelbezug zu
    vermeiden (classifier nutzt ``extract_frames`` aus diesem Modul).
    """
    from kvr.triage import classifier

    crash.severity = classify_severity(crash.output)
    crash.exploitability = classify_exploitability(crash.output)
    crash.dedup_hash = hashlib.sha1(_signature(crash).encode()).hexdigest()[:16]
    crash.assessment = classifier.classify(crash)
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


def dedup_counts(crashes_dir: Path) -> dict[str, int]:
    """Haeufigkeit je Dedup-Hash ueber alle Crashes (vor dem Dedup-Filter).

    Fuer den Uebersichts-Report: wie viele rohe Crashes jeder eindeutige Befund
    zusammenfasst. Nur die Signatur wird berechnet (keine volle Klassifizierung).
    """
    counts: dict[str, int] = {}
    for meta in sorted(Path(crashes_dir).glob("*.json")):
        crash = Crash.from_meta_file(meta)
        digest = hashlib.sha1(_signature(crash).encode()).hexdigest()[:16]
        counts[digest] = counts.get(digest, 0) + 1
    return counts
