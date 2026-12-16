"""Korpus-/Seed-Verwaltung.

Haelt die bekannten Eingaben auf der Platte vor. Zu jeder Eingabe kann die
zugehoerige Coverage als ``<sha1>.cov``-Sidecar gespeichert werden, damit der
Korpus spaeter ohne erneute Ausfuehrung minimiert werden kann.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from kvr.fuzzing.scheduler import CorpusEntry


class Corpus:
    def __init__(self, directory: Path) -> None:
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)

    def load(self) -> list[bytes]:
        """Alle gespeicherten Eingaben (ohne Coverage) laden."""
        return [p.read_bytes() for p in sorted(self.dir.glob("*.bin"))]

    def load_entries(self) -> list[CorpusEntry]:
        """Alle Eingaben samt Coverage-Sidecar laden."""
        entries: list[CorpusEntry] = []
        for path in sorted(self.dir.glob("*.bin")):
            coverage: frozenset[int] = frozenset()
            cov_path = path.with_suffix(".cov")
            if cov_path.exists():
                try:
                    coverage = frozenset(json.loads(cov_path.read_text(encoding="utf-8")))
                except (OSError, ValueError):
                    coverage = frozenset()
            entries.append(CorpusEntry(data=path.read_bytes(), coverage=coverage, path=path))
        return entries

    def add(self, data: bytes, coverage: frozenset[int] | None = None) -> Path:
        """Eingabe speichern (benannt nach SHA-1); optional Coverage-Sidecar."""
        digest = hashlib.sha1(data).hexdigest()
        path = self.dir / f"{digest}.bin"
        if not path.exists():
            path.write_bytes(data)
        if coverage:
            path.with_suffix(".cov").write_text(
                json.dumps(sorted(int(pc) for pc in coverage)), encoding="utf-8"
            )
        return path

    def remove(self, path: Path) -> None:
        """Eine Eingabe und ihr Coverage-Sidecar loeschen."""
        path = Path(path)
        for target in (path, path.with_suffix(".cov")):
            try:
                target.unlink()
            except OSError:
                pass

    def seed(self, inputs: list[bytes]) -> None:
        """Start-Eingaben in den Korpus aufnehmen."""
        for data in inputs:
            self.add(data)

    def __len__(self) -> int:
        return sum(1 for _ in self.dir.glob("*.bin"))
