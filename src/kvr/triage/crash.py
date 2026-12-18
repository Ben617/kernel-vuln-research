"""Datenmodell fuer einen gespeicherten Crash."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from kvr.triage.classifier import Assessment


@dataclass
class Crash:
    id: str
    os: str
    target: str
    output: str = ""
    input_size: int = 0
    timed_out: bool = False
    artifacts: dict = field(default_factory=dict)
    input_path: Path | None = None

    # von der Analyse gesetzt
    severity: str = "unknown"
    exploitability: str = "UNKNOWN"
    dedup_hash: str = ""
    # vom Bewertungsmodul (classifier) gesetzt: Grund/Art/Fehlereingabe.
    assessment: Assessment | None = None

    @classmethod
    def from_meta_file(cls, meta_path: Path) -> Crash:
        """Crash aus der ``<id>.json``-Metadatei laden."""
        data = json.loads(Path(meta_path).read_text(encoding="utf-8"))
        input_path = meta_path.with_suffix(".bin")
        return cls(
            id=data.get("id", meta_path.stem),
            os=data.get("os", "unknown"),
            target=data.get("target", ""),
            output=data.get("output", ""),
            input_size=data.get("input_size", 0),
            timed_out=data.get("timed_out", False),
            artifacts=data.get("artifacts", {}),
            input_path=input_path if input_path.exists() else None,
        )
