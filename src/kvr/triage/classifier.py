"""Bewertungsmodul: klassifiziert einen Crash nach Grund, Art und Fehlereingabe.

Waehrend ``analyzer.py`` dedupliziert und grob Severity/Exploitability einstuft,
ordnet dieses Modul jeden Absturz entlang dreier Achsen ein – rein text-/byte-
basiert (keine echte VM noetig) und damit voll testbar:

* **Grund** – die Bug-Klasse (use-after-free, slab-out-of-bounds, null-ptr-deref,
  general-protection-fault, kernel-bug, hung-task, undefined-behavior ...). Aus
  der Kernel-/KASAN-Ausgabe per geordneter Musterliste (erste Regel gewinnt).
* **Art** – der Mechanismus (Sanitizer-Report vs. Kernel-Assertion vs.
  CPU-Exception vs. Hang) plus Zugriffsart (read/write/exec), Zugriffsgroesse,
  betroffene Speicherregion (slab/heap, stack, global, null-page, vmalloc) und
  die fehlerverursachende Funktion (oberster Stack-Frame).
* **Fehlereingabe** – ein Profil der ausloesenden Eingabe: Groesse, Entropie,
  Anteil druckbarer Bytes, laengster Byte-Run, der als 4-Byte-LE dekodierte
  Selektor (ioctl/syscall) und eine Heuristik "sieht strukturiert aus".

Die Regeln sind bewusst transparent und leicht erweiterbar.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import asdict, dataclass

from kvr.triage.analyzer import extract_frames
from kvr.triage.crash import Crash

# -- Grund (Bug-Klasse) ----------------------------------------------------
# Geordnet von spezifisch nach allgemein; die erste passende Regel gewinnt.
_CAUSE_RULES: list[tuple[str, str]] = [
    (r"use[- ]after[- ]free", "use-after-free"),
    (r"double[- ]free|invalid[- ]free", "double-free"),
    (r"slab[- ]out[- ]of[- ]bounds", "slab-out-of-bounds"),
    (r"global[- ]out[- ]of[- ]bounds", "global-out-of-bounds"),
    (r"stack[- ]out[- ]of[- ]bounds", "stack-out-of-bounds"),
    # UBSAN vor der generischen OOB-Regel: "UBSAN: array-index-out-of-bounds"
    # ist eine UBSAN-Meldung, kein KASAN-OOB.
    (r"\bubsan", "undefined-behavior"),
    (r"out[- ]of[- ]bounds", "out-of-bounds"),
    (r"use[- ]of[- ]uninit|kmsan", "uninit-value"),
    (r"null[- ]?(ptr|pointer) deref|null[- ]pointer", "null-ptr-deref"),
    (r"general protection fault|gpf", "general-protection-fault"),
    (r"invalid opcode", "invalid-opcode"),
    (r"divide[- ]error|division by zero|divide[- ]by[- ]zero", "divide-by-zero"),
    (r"detected buffer overflow|fortify", "fortify-overflow"),
    (r"refcount_t", "refcount-overflow"),
    # Hang-Signaturen vor der generischen kernel-bug-Regel: Lockup-Meldungen
    # enthalten oft selbst "BUG:" (z.B. "watchdog: BUG: soft lockup").
    (r"hung task", "hung-task"),
    (r"soft lockup", "soft-lockup"),
    (r"hard lockup", "hard-lockup"),
    (r"rcu stall", "rcu-stall"),
    (r"deadlock|circular locking", "deadlock"),
    (r"kernel bug at|bug_on|\bbug:", "kernel-bug"),
    (r"warning:", "warning"),
]

# -- Art / Mechanismus -----------------------------------------------------
_MECHANISM_RULES: list[tuple[str, str]] = [
    (r"kasan|kfence|kmsan|\bubsan", "sanitizer-report"),
    (r"kernel bug at|bug_on|\bbug:|invalid opcode", "kernel-assertion"),
    (r"general protection fault|unable to handle kernel|\boops|page fault", "cpu-exception"),
    (r"hung task|soft lockup|hard lockup|rcu stall|deadlock|stall", "hang"),
    (r"warning:", "warning"),
]

# Welche Region deutet welches Schluesselwort an (geordnet).
_REGION_RULES: list[tuple[str, str]] = [
    (r"use[- ]after[- ]free|slab[- ]out[- ]of[- ]bounds|kmalloc|slab|freed by|"
     r"allocated by", "slab"),
    (r"stack[- ]out[- ]of[- ]bounds|stack", "stack"),
    (r"global[- ]out[- ]of[- ]bounds|global", "global"),
    (r"vmalloc", "vmalloc"),
    (r"null[- ]?(ptr|pointer)|null[- ]pointer|address 0{4,}", "null-page"),
]

# Groessere Zahl = ernster. Dient nur zur Einordnung im Zusammenfassungstext.
_HANG_CAUSES = {"hung-task", "soft-lockup", "hard-lockup", "rcu-stall", "deadlock"}

_PRINTABLE = set(range(0x20, 0x7F))


@dataclass
class InputProfile:
    """Merkmale der ausloesenden Fehlereingabe."""

    size: int = 0
    empty: bool = True
    entropy: float = 0.0        # Shannon-Entropie in Bit/Byte (0..8)
    printable_ratio: float = 0.0  # Anteil druckbarer ASCII-Bytes
    max_run: int = 0            # laengste Folge gleicher Bytes
    selector: int | None = None  # erste 4 Bytes als LE-u32 (ioctl/syscall-Code)
    looks_structured: bool = False


@dataclass
class Assessment:
    """Mehrachsige Einstufung eines Crashes."""

    cause: str = "unknown"      # Bug-Klasse
    mechanism: str = "unknown"  # sanitizer-report | kernel-assertion | cpu-exception | hang
    access: str = "unknown"     # read | write | exec | unknown
    access_size: int | None = None
    region: str = "unknown"     # slab | stack | global | vmalloc | null-page | unknown
    fault_function: str = ""    # oberster Stack-Frame
    input_profile: InputProfile | None = None
    confidence: str = "low"     # high | medium | low
    summary: str = ""

    def to_dict(self) -> dict:
        """JSON-taugliche Darstellung (fuer Export/Weiterverarbeitung)."""
        d = asdict(self)
        return d


def shannon_entropy(data: bytes) -> float:
    """Shannon-Entropie in Bit/Byte (0 = konstant, 8 = maximal zufaellig)."""
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def longest_run(data: bytes) -> int:
    """Laenge der laengsten Folge identischer Bytes."""
    best = run = 0
    prev: int | None = None
    for b in data:
        run = run + 1 if b == prev else 1
        prev = b
        best = max(best, run)
    return best


def profile_input(data: bytes, size: int | None = None) -> InputProfile:
    """Die Fehlereingabe charakterisieren.

    ``size`` ueberschreibt die Laenge, falls die Rohbytes nicht vorliegen (dann
    bleibt nur die Groesse aussagekraeftig).
    """
    n = size if size is not None else len(data)
    if not data:
        return InputProfile(size=n, empty=(n == 0))
    ent = shannon_entropy(data)
    printable = sum(1 for b in data if b in _PRINTABLE) / len(data)
    run = longest_run(data)
    selector = int.from_bytes(data[:4], "little") if len(data) >= 4 else None
    # "Strukturiert": nicht nahe am Zufall, oder viel Text, oder lange Runs.
    structured = ent < 6.0 or printable > 0.7 or run >= 4
    return InputProfile(
        size=n,
        empty=False,
        entropy=round(ent, 2),
        printable_ratio=round(printable, 2),
        max_run=run,
        selector=selector,
        looks_structured=structured,
    )


def _first_match(rules: list[tuple[str, str]], low: str, default: str) -> str:
    for pattern, label in rules:
        if re.search(pattern, low):
            return label
    return default


def classify_cause(text: str) -> str:
    return _first_match(_CAUSE_RULES, text.lower(), "unknown")


def classify_mechanism(text: str) -> str:
    return _first_match(_MECHANISM_RULES, text.lower(), "unknown")


def classify_region(text: str) -> str:
    return _first_match(_REGION_RULES, text.lower(), "unknown")


def parse_access(text: str) -> tuple[str, int | None]:
    """Zugriffsart und -groesse aus einer KASAN-Zeile lesen.

    Beispiele: "Read of size 8 at addr ..." / "Write of size 16 at addr ...".
    Faellt auf einen Instruction-Fetch (exec) zurueck, wenn das Log es nennt.
    """
    low = text.lower()
    m = re.search(r"\b(read|write) of size (\d+)", low)
    if m:
        return m.group(1), int(m.group(2))
    if "instruction fetch" in low:
        return "exec", None
    if re.search(r"\bwrite\b", low):
        return "write", None
    if re.search(r"\bread\b", low):
        return "read", None
    return "unknown", None


def _summary(a: Assessment) -> str:
    parts = [a.cause]
    acc = a.access
    if a.access_size is not None:
        acc = f"{acc}, {a.access_size} B"
    if a.access != "unknown":
        parts.append(f"Zugriff {acc}")
    if a.region != "unknown":
        parts.append(f"Region {a.region}")
    if a.fault_function:
        parts.append(f"Funktion {a.fault_function}")
    if a.input_profile:
        ip = a.input_profile
        tag = "strukturiert" if ip.looks_structured else "zufaellig"
        parts.append(f"Eingabe {ip.size} B, {tag}")
    return "; ".join(parts)


def classify(crash: Crash) -> Assessment:
    """Einen Crash mehrachsig einstufen (Grund, Art, Fehlereingabe)."""
    # kmsg-Artefakt mitbetrachten: dort steht oft der vollstaendige KASAN-Report.
    kmsg = ""
    if isinstance(crash.artifacts, dict):
        kmsg = str(crash.artifacts.get("kmsg", ""))
    text = f"{crash.output}\n{kmsg}"

    cause = classify_cause(text)
    mechanism = classify_mechanism(text)
    if mechanism == "unknown" and cause in _HANG_CAUSES:
        mechanism = "hang"
    access, access_size = parse_access(text)
    region = classify_region(text)
    frames = extract_frames(text)
    fault_function = frames[0] if frames else ""

    data = b""
    if crash.input_path is not None:
        try:
            data = crash.input_path.read_bytes()
        except OSError:
            data = b""
    profile = profile_input(data, size=crash.input_size or len(data))

    # Konfidenz: beide Hauptachsen erkannt -> hoch; eine -> mittel; keine -> niedrig.
    known = (cause != "unknown") + (mechanism != "unknown")
    confidence = {2: "high", 1: "medium", 0: "low"}[known]

    assessment = Assessment(
        cause=cause,
        mechanism=mechanism,
        access=access,
        access_size=access_size,
        region=region,
        fault_function=fault_function,
        input_profile=profile,
        confidence=confidence,
    )
    assessment.summary = _summary(assessment)
    return assessment
