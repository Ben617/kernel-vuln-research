"""Korpus-Priorisierung und -Minimierung (coverage-basiert).

Reine, testbare Funktionen – die Engine nutzt sie, um bevorzugt Eingaben zu
mutieren, die *seltene* Coverage abdecken (mehr Chance auf neue Pfade), und um
den Korpus auf eine coverage-aequivalente Teilmenge zu reduzieren.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass
class CorpusEntry:
    """Eine Korpus-Eingabe samt zugehoeriger Coverage."""

    data: bytes
    coverage: frozenset[int] = frozenset()
    path: Path | None = None
    chosen: int = 0


def coverage_frequencies(entries: list[CorpusEntry]) -> dict[int, int]:
    """Zaehlen, von wie vielen Eingaben jeder PC abgedeckt wird."""
    freq: dict[int, int] = {}
    for entry in entries:
        for pc in entry.coverage:
            freq[pc] = freq.get(pc, 0) + 1
    return freq


def rarity_weights(entries: list[CorpusEntry]) -> list[float]:
    """Gewicht je Eingabe = Summe 1/Haeufigkeit ueber ihre PCs.

    Eingaben, die seltene Coverage abdecken, erhalten ein hoeheres Gewicht.
    Eingaben ohne Coverage bekommen ein kleines Grundgewicht, bleiben also
    waehlbar, werden aber nicht bevorzugt.
    """
    freq = coverage_frequencies(entries)
    weights: list[float] = []
    for entry in entries:
        if entry.coverage:
            weights.append(sum(1.0 / freq[pc] for pc in entry.coverage))
        else:
            weights.append(0.1)
    return weights


def weighted_choice(rng, entries: list[CorpusEntry], weights: list[float]) -> CorpusEntry:
    """Gewichtete Zufallsauswahl einer Eingabe."""
    total = sum(weights)
    if total <= 0:
        return entries[rng.randrange(len(entries))]
    threshold = rng.random() * total
    upto = 0.0
    for entry, weight in zip(entries, weights, strict=False):
        upto += weight
        if threshold <= upto:
            return entry
    return entries[-1]


def minimize_corpus(entries: list[CorpusEntry]) -> list[CorpusEntry]:
    """Greedy Set-Cover: kleinste Teilmenge, die alle PCs abdeckt.

    In jedem Schritt wird die Eingabe gewaehlt, die die meisten noch nicht
    abgedeckten PCs beitraegt; bei Gleichstand die kleinere Eingabe (AFL-Idee
    des "favored"-Set). Eingaben ohne zusaetzlichen Beitrag fallen weg.
    """
    all_pcs: set[int] = set()
    for entry in entries:
        all_pcs |= entry.coverage

    kept: list[CorpusEntry] = []
    covered: set[int] = set()
    remaining = list(entries)
    while covered != all_pcs and remaining:
        best = max(remaining, key=lambda e: (len(e.coverage - covered), -len(e.data)))
        gain = best.coverage - covered
        if not gain:
            break
        kept.append(best)
        covered |= best.coverage
        remaining.remove(best)
    return kept
