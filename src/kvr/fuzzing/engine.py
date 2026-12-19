"""Fuzzing-Schleife.

Minimaler, zielunabhaengiger Ablauf:

    Seed -> Mutation -> Ausfuehrung -> Crash? -> speichern

Die Engine kennt das Target nur ueber die abstrakte ``Target``-Schnittstelle.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

from kvr.config import FuzzingConfig
from kvr.fuzzing.corpus import Corpus
from kvr.fuzzing.dictionary import Dictionary
from kvr.fuzzing.mutator import Mutator
from kvr.fuzzing.scheduler import CorpusEntry, rarity_weights, weighted_choice
from kvr.fuzzing.structure import FieldLayout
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
        self.corpus = Corpus(corpus_dir)
        self.stats = FuzzStats()
        self._seen_pcs: set[int] = set()  # bisher beobachtete Kernel-PCs
        self._seen_crashes: set[str] = set()  # Signaturen bereits gespeicherter Crashes

        # Dictionary aus Target-Tokens und optionaler Datei aufbauen.
        dictionary = Dictionary(target.dictionary_tokens())
        if config.dict_path:
            dictionary.extend(Dictionary.from_file(config.dict_path).tokens)
        # Optionales Eingabe-Layout fuer feldbewusste Mutation.
        structure = FieldLayout.from_specs(config.structure) if config.structure else None
        self.mutator = Mutator(
            seed=config.seed,
            max_size=config.max_input_size,
            dictionary=dictionary,
            structure=structure,
        )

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
        # Zusaetzlich von Hand gebaute Start-Eingaben aus seed_dir (versioniert,
        # z.B. seeds/hevd/) – gueltige Aufrufe je Ziel, die der Mutator weitertreibt.
        file_seeds = self._seed_dir_inputs()
        if file_seeds:
            self.corpus.seed(file_seeds)
        if len(self.corpus) == 0:
            # Mindestens eine Start-Eingabe, damit die Mutation etwas hat.
            self.corpus.add(self.mutator.random_bytes())

    def _seed_dir_inputs(self) -> list[bytes]:
        """``*.bin``-Start-Eingaben aus ``config.seed_dir`` laden (falls gesetzt)."""
        if not self.config.seed_dir:
            return []
        seed_dir = Path(self.config.seed_dir)
        if not seed_dir.is_dir():
            log.warning("seed_dir %s nicht gefunden – uebersprungen.", seed_dir)
            return []
        return [p.read_bytes() for p in sorted(seed_dir.glob("*.bin"))]

    def _loop(self) -> None:
        entries = self.corpus.load_entries() or [CorpusEntry(data=b"\x00")]
        for entry in entries:
            self._seen_pcs |= entry.coverage
        weights = rarity_weights(entries)
        iterations = self.config.iterations
        i = 0
        while iterations == 0 or i < iterations:
            i += 1
            base = weighted_choice(self.mutator.rng, entries, weights)
            base.chosen += 1
            payload = self.mutator.mutate(base.data)

            if self.dry_run:
                self.stats.executions += 1
                continue

            result = self.target.execute(payload)
            self.stats.executions += 1
            if result.timed_out:
                self.stats.timeouts += 1
            if result.crashed:
                # Nur eindeutige Crashes speichern (sonst flutet ein re-crashendes
                # Mutant das Verzeichnis). stats.crashes = Anzahl eindeutiger Crashes.
                sig = self._crash_signature(result)
                if sig not in self._seen_crashes:
                    self._seen_crashes.add(sig)
                    self.stats.crashes += 1
                    self._save_crash(payload, result)

            # Coverage-Feedback: neue PCs -> Eingabe ist "interessant".
            if result.coverage:
                new = result.coverage - self._seen_pcs
                if new:
                    self._seen_pcs |= new
                    self.corpus.add(payload, coverage=result.coverage)
                    entries.append(CorpusEntry(data=payload, coverage=result.coverage))
                    weights = rarity_weights(entries)  # nur bei neuem Fund neu gewichten
                    self.stats.new_finds += 1

    @staticmethod
    def _crash_signature(result) -> str:
        """Normalisierte Signatur eines Crashes (Adressen/Zahlen entfernt)."""
        norm = re.sub(r"0x[0-9a-fA-F]+", "0xADDR", result.output.lower())
        norm = re.sub(r"\d+", "N", norm)
        return hashlib.sha1(norm.encode()).hexdigest()

    def _save_crash(self, payload: bytes, result) -> None:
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
