"""Abstrakte Target-Basisklasse.

Ein *Target* kapselt, WIE ein Testfall an den Kernel uebergeben wird und WIE
ein Absturz/Fehlerzustand erkannt wird. Konkrete Implementierungen (Linux,
Windows) erben hiervon.
"""

from __future__ import annotations

import abc
from dataclasses import dataclass, field
from typing import Optional  # noqa: F401  (in Subklassen/Typannotationen genutzt)


@dataclass
class ExecResult:
    """Ergebnis der Ausfuehrung eines einzelnen Testfalls."""

    crashed: bool = False
    timed_out: bool = False
    output: str = ""
    # Rohdaten fuer die Triage (z.B. dmesg-Ausschnitt, Bugcheck-Code, Register).
    artifacts: dict = field(default_factory=dict)
    # Vom Testfall erfasste Kernel-PCs (KCOV), falls Coverage aktiv ist.
    coverage: Optional[frozenset] = None


class Target(abc.ABC):
    """Basisklasse fuer alle Fuzzing-Ziele."""

    os_name: str = "generic"
    # True, sobald das Target pro Testfall Coverage liefert (ExecResult.coverage).
    has_coverage: bool = False

    def __init__(self, config) -> None:  # noqa: ANN001 (kvr.config.Config)
        self.config = config

    # -- Lebenszyklus ------------------------------------------------------
    def setup(self) -> None:
        """Einmalige Vorbereitung (Geraet oeffnen, Symbole laden, ...)."""

    def teardown(self) -> None:
        """Aufraeumen nach dem Lauf."""

    # -- Kern-API ----------------------------------------------------------
    @abc.abstractmethod
    def execute(self, payload: bytes) -> ExecResult:
        """Einen Testfall ausfuehren und das Ergebnis zurueckgeben."""

    @abc.abstractmethod
    def describe(self) -> str:
        """Kurzbeschreibung des Ziels fuer Logs/Reports."""

    def seed_inputs(self) -> list[bytes]:
        """Optionale Start-Eingaben fuer den Korpus."""
        return []


class StubTarget(Target):
    """Sicheres Platzhalter-Ziel ohne echte Kernel-Interaktion.

    Nuetzlich fuer Trockenlaeufe (`--dry-run`) und Tests: fuehrt nichts aus,
    meldet nie einen Crash.
    """

    os_name = "stub"

    def execute(self, payload: bytes) -> ExecResult:  # noqa: D102
        return ExecResult(crashed=False, output=f"stub:{len(payload)}B")

    def describe(self) -> str:  # noqa: D102
        return "StubTarget (keine echte Kernel-Interaktion)"
