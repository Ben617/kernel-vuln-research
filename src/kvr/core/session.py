"""Research-Session – verdrahtet Config, Target, Fuzzing-Engine und Triage.

Die Session ist der zentrale Einstiegspunkt, den die CLI benutzt. Sie kennt die
Pfade, erzeugt das passende Target und stellt die Engine bereit.
"""

from __future__ import annotations

import logging
from pathlib import Path

from kvr.config import Config
from kvr.fuzzing.engine import FuzzEngine
from kvr.targets import create_target
from kvr.targets.base import Target

log = logging.getLogger("kvr.session")


class Session:
    """Buendelt Konfiguration und Laufzeitobjekte eines Research-Laufs."""

    def __init__(self, config: Config) -> None:
        self.config = config
        self._ensure_dirs()

    # -- Pfade -------------------------------------------------------------
    def _ensure_dirs(self) -> None:
        for p in (
            self.config.paths.workdir,
            self.config.paths.corpus,
            self.config.paths.crashes,
            self.config.paths.reports,
        ):
            Path(p).mkdir(parents=True, exist_ok=True)

    @property
    def crashes_dir(self) -> Path:
        return Path(self.config.paths.crashes)

    @property
    def corpus_dir(self) -> Path:
        return Path(self.config.paths.corpus)

    @property
    def reports_dir(self) -> Path:
        return Path(self.config.paths.reports)

    # -- Fabriken ----------------------------------------------------------
    def build_target(self, os_override: str | None = None) -> Target:
        """Erzeugt das konfigurierte (oder ueberschriebene) Target."""
        os_name = os_override or self.config.target.os
        log.info("Erzeuge Target fuer OS=%s", os_name)
        return create_target(os_name, self.config)

    def build_engine(self, target: Target, dry_run: bool = False) -> FuzzEngine:
        return FuzzEngine(
            target=target,
            config=self.config.fuzzing,
            crashes_dir=self.crashes_dir,
            corpus_dir=self.corpus_dir,
            dry_run=dry_run,
        )
