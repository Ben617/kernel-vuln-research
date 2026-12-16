"""Korpus-/Seed-Verwaltung.

Haelt die bekannten Eingaben auf der Platte vor und erlaubt das Hinzufuegen
neuer, interessanter Testfaelle.
"""

from __future__ import annotations

import hashlib
from pathlib import Path


class Corpus:
    def __init__(self, directory: Path) -> None:
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)

    def load(self) -> list[bytes]:
        """Alle gespeicherten Eingaben laden."""
        return [p.read_bytes() for p in sorted(self.dir.glob("*.bin"))]

    def add(self, data: bytes) -> Path:
        """Eingabe speichern (benannt nach ihrem SHA-1), Pfad zurueckgeben."""
        digest = hashlib.sha1(data).hexdigest()
        path = self.dir / f"{digest}.bin"
        if not path.exists():
            path.write_bytes(data)
        return path

    def seed(self, inputs: list[bytes]) -> None:
        """Start-Eingaben in den Korpus aufnehmen."""
        for data in inputs:
            self.add(data)

    def __len__(self) -> int:
        return sum(1 for _ in self.dir.glob("*.bin"))
