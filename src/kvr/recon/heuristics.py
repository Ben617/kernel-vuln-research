"""Bug-Heuristiken ueber Treiber-Quellen (Phase 4 der statischen Analyse).

Markiert *auffaellige* Muster als **Priorisierungs-Zeiger** fuer den Fuzzer –
nie als Bug-Beweis. Rein textuell und bewusst grob: ein Treffer sagt "hier
genauer hinschauen / diesen Pfad zuerst fuzzen", nicht "hier ist ein Bug".

Gefundene feste Puffergroessen (``char buf[N]``) werden ausserdem als
Dictionary-Kandidaten zurueckgegeben – rund um solche Grenzen findet der Fuzzer
Ueberlaeufe schneller.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# (Kind, Beschreibung, Regex) – jede Zeile wird gegen alle Muster geprueft.
_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "copy_from_user",
        "Nutzergesteuerte Kopie – Laenge gegen Puffergroesse pruefen.",
        re.compile(r"\bcopy_from_user\s*\("),
    ),
    (
        "unsafe-copy",
        "Ungebundene Kopie/Format – moeglicher Ueberlauf.",
        re.compile(r"\b(memcpy|strcpy|strcat|sprintf)\s*\("),
    ),
    (
        "get_user",
        "Direkter Wert aus dem User-Space – Wertebereich pruefen.",
        re.compile(r"\bget_user\s*\("),
    ),
]

# Allokation mit (potenziell) nutzergesteuerter Groesse -> Integer-Overflow.
_ALLOC_RE = re.compile(r"\b(k[zmc]alloc|kmalloc|vmalloc)\s*\(\s*([^,\)]+)")
# Feste Puffergroesse: char buf[N] (N dezimal oder hex).
_BUFFER_RE = re.compile(r"\bchar\s+\w+\s*\[\s*(0[xX][0-9a-fA-F]+|\d+)\s*\]")


@dataclass
class Finding:
    """Ein heuristischer Zeiger auf einen pruefenswerten Code-Pfad."""

    kind: str
    detail: str
    line: int
    snippet: str
    function: str | None = None  # umgebende Funktion (fuer Report-Querverweis)


# Funktionskopf auf Spaltenebene 0: Rueckgabetyp ... name(args) [ {]. Bewusst grob
# (keine mehrzeiligen Signaturen) – reicht fuer die Zuordnung Finding -> Funktion.
_FUNC_RE = re.compile(r"^[A-Za-z_][\w\s\*]*?\b(\w+)\s*\([^;]*\)\s*\{?\s*$")
_FUNC_KEYWORDS = {"if", "for", "while", "switch", "return", "sizeof", "do"}


def _is_user_controlled_size(expr: str) -> bool:
    """Grob: sieht die Allokationsgroesse nutzergesteuert aus (keine Konstante)?"""
    e = expr.strip()
    if "sizeof" in e:
        return False
    # Reine Zahl/Konstanten-Ausdruck -> nicht nutzergesteuert.
    return not re.fullmatch(r"[0-9xXa-fA-F\s*+\-]+", e)


def scan_heuristics(text: str) -> list[Finding]:
    """Quelltext zeilenweise auf auffaellige Muster pruefen (Zeiger, kein Beweis)."""
    findings: list[Finding] = []
    current_func: str | None = None
    for lineno, raw in enumerate(text.splitlines(), start=1):
        fm = _FUNC_RE.match(raw)
        if fm and fm.group(1) not in _FUNC_KEYWORDS:
            current_func = fm.group(1)
        line = raw.strip()
        if not line or line.startswith(("//", "*", "#")):
            continue
        for kind, detail, pattern in _PATTERNS:
            if pattern.search(line):
                findings.append(Finding(kind, detail, lineno, line, current_func))
        alloc = _ALLOC_RE.search(line)
        if alloc and _is_user_controlled_size(alloc.group(2)):
            findings.append(Finding(
                "alloc-size",
                "Allokationsgroesse evtl. nutzergesteuert – Integer-Overflow moeglich.",
                lineno, line, current_func,
            ))
        if _BUFFER_RE.search(line):
            findings.append(Finding(
                "fixed-buffer",
                "Feste Puffergroesse – Ueberlauf-Ziel; Groesse ins Dictionary.",
                lineno, line, current_func,
            ))
    return findings


def buffer_sizes(findings: list[Finding]) -> list[int]:
    """Feste Puffergroessen aus ``fixed-buffer``-Findings (fuer das Dictionary)."""
    sizes: list[int] = []
    for f in findings:
        if f.kind != "fixed-buffer":
            continue
        m = _BUFFER_RE.search(f.snippet)
        if m:
            try:
                sizes.append(int(m.group(1), 0))
            except ValueError:
                pass
    return sorted(set(sizes))
