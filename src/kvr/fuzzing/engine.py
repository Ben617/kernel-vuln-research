"""Fuzzing-Schleife.

Minimaler, zielunabhaengiger Ablauf:

    Seed -> Mutation -> Ausfuehrung -> Crash? -> speichern

Die Engine kennt das Target nur ueber die abstrakte ``Target``-Schnittstelle.
"""

from __future__ import annotations

import json
import logging
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

from kvr.config import FuzzingConfig
from kvr.fuzzing.corpus import Corpus
from kvr.fuzzing.mutator import Mutator
from kvr.targets.base import Target

log = logging.getLogger("kvr.engine")


@dataclass
class FuzzStats:
    executions: int = 0
    crashes: int = 0
    timeouts: int = 0
    new_finds: int = 0   # Eingaben, die neue Coverage brachten
    coverage: int = 0    # Gesamtzahl eindeutiger Kernel-PCs (KCOV)
    started_at: float = 0.0

    @property
    def elapsed(self) -> float:
        return time.monotonic() - self.started_at if self.started_at else 0.0

    @property
    def exec_per_sec(self) -> float:
        return self.executions / self.elapsed if self.elapsed > 0 else 0.0


class FuzzEngine:
    def __init__(
        self,
        target: Target,
        config: FuzzingConfig,
        crashes_dir: Path,
        corpus_dir: Path,
        dry_run: bool = False,
    ) -> None:
        self.target = target
        self.config = config
        self.crashes_dir = Path(crashes_dir)
        self.dry_run = dry_run
        self.mutator = Mutator(seed=config.seed, max_size=config.max_input_size)
        self.corpus = Corpus(corpus_dir)
        self.stats = FuzzStats()
        self._seen_pcs: set[int] = set()  # bisher beobachtete Kernel-PCs

    def run(self) -> FuzzStats:
        """Fuzzing-Schleife starten. Liefert die Laufstatistik."""
        self.target.setup()
        try:
            self._seed_corpus()
            self.stats.started_at = time.monotonic()
            log.info(
                "Starte Fuzzing gegen %s (iterations=%s, dry_run=%s)",
                self.target.describe(),
                self.config.iterations or "∞",
                self.dry_run,
            )
            self._loop()
        finally:
            self.stats.coverage = len(self._seen_pcs)
            self.target.teardown()
        log.info(
            "Fertig: %d Ausfuehrungen, %d Crashes, %d Timeouts, "
            "Coverage=%d PCs (%d Funde), Korpus=%d (%.0f exec/s)",
            self.stats.executions,
            self.stats.crashes,
            self.stats.timeouts,
            self.stats.coverage,
            self.stats.new_finds,
            len(self.corpus),
            self.stats.exec_per_sec,
        )
        return self.stats

    # -- intern ------------------------------------------------------------
    def _seed_corpus(self) -> None:
        seeds = self.target.seed_inputs()
        if seeds:
            self.corpus.seed(seeds)
        if len(self.corpus) == 0:
            # Mindestens eine Start-Eingabe, damit die Mutation etwas hat.
            self.corpus.add(self.mutator.random_bytes())

    def _loop(self) -> None:
        pool = self.corpus.load() or [b"\x00"]
        iterations = self.config.iterations
        i = 0
        while iterations == 0 or i < iterations:
            i += 1
            base = pool[self.mutator.rng.randrange(len(pool))]
            payload = self.mutator.mutate(base)

            if self.dry_run:
                self.stats.executions += 1
                continue

            result = self.target.execute(payload)
            self.stats.executions += 1
            if result.timed_out:
                self.stats.timeouts += 1
            if result.crashed:
                self.stats.crashes += 1
                self._save_crash(payload, result)
                pool.append(payload)  # crashende Eingabe weiter mutieren

            # Coverage-Feedback: neue Kernel-PCs -> Eingabe ist "interessant".
            if result.coverage:
                new = result.coverage - self._seen_pcs
                if new:
                    self._seen_pcs |= new
                    self.corpus.add(payload)
                    pool.append(payload)
                    self.stats.new_finds += 1

    def _save_crash(self, payload: bytes, result) -> None:  # noqa: ANN001
        crash_id = uuid.uuid4().hex[:12]
        self.crashes_dir.mkdir(parents=True, exist_ok=True)
        (self.crashes_dir / f"{crash_id}.bin").write_bytes(payload)
        meta = {
            "id": crash_id,
            "target": self.target.describe(),
            "os": self.target.os_name,
            "timed_out": result.timed_out,
            "output": result.output,
            "artifacts": result.artifacts,
            "input_size": len(payload),
        }
        (self.crashes_dir / f"{crash_id}.json").write_text(
            json.dumps(meta, indent=2), encoding="utf-8"
        )
        log.warning("Crash gespeichert: %s", crash_id)
