"""Test der Coverage-Feedback-Schleife der Engine (ohne echtes KCOV).

Ein Fake-Target liefert pro Testfall eine Coverage-Menge, die vom ersten
Payload-Byte abhaengt. Die Engine muss daraus neue Eingaben in den Korpus
aufnehmen und die Coverage-Statistik erhoehen.
"""

from __future__ import annotations

from kvr.config import Config
from kvr.fuzzing.engine import FuzzEngine
from kvr.targets.base import ExecResult, Target


class FakeCoverageTarget(Target):
    """Jedes Payload-Byte 0..255 entspricht einer eigenen 'Kante'."""

    os_name = "fake"
    has_coverage = True

    def execute(self, payload: bytes) -> ExecResult:
        pc = payload[0] if payload else 0
        return ExecResult(crashed=False, coverage=frozenset({pc}))

    def describe(self) -> str:
        return "FakeCoverageTarget"


def test_coverage_feedback_grows_corpus(tmp_path):
    cfg = Config()
    cfg.fuzzing.seed = 1  # reproduzierbar
    cfg.fuzzing.iterations = 500
    cfg.fuzzing.max_input_size = 32

    engine = FuzzEngine(
        target=FakeCoverageTarget(cfg),
        config=cfg.fuzzing,
        crashes_dir=tmp_path / "crashes",
        corpus_dir=tmp_path / "corpus",
        dry_run=False,
    )
    corpus_before = len(engine.corpus)
    stats = engine.run()

    assert stats.executions == 500
    assert stats.coverage > 1                  # mehrere eindeutige PCs entdeckt
    assert stats.new_finds == stats.coverage   # je neuer PC ein Korpus-Fund
    assert len(engine.corpus) > corpus_before  # interessante Eingaben gespeichert


def test_no_coverage_means_no_growth(tmp_path):
    """Ohne Coverage (coverage=None) waechst der Korpus nicht durch Feedback."""

    class NoCovTarget(Target):
        os_name = "fake"

        def execute(self, payload: bytes) -> ExecResult:
            return ExecResult(crashed=False)

        def describe(self) -> str:
            return "NoCovTarget"

    cfg = Config()
    cfg.fuzzing.seed = 1
    cfg.fuzzing.iterations = 100

    engine = FuzzEngine(
        target=NoCovTarget(cfg),
        config=cfg.fuzzing,
        crashes_dir=tmp_path / "crashes",
        corpus_dir=tmp_path / "corpus",
        dry_run=False,
    )
    stats = engine.run()
    assert stats.coverage == 0
    assert stats.new_finds == 0
    # Nur die eine automatische Seed-Eingabe, kein Zuwachs durch Feedback.
    assert len(engine.corpus) == 1
