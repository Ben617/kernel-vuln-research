"""Smoke-Tests: pruefen, dass das Grundgeruest zusammenpasst."""

from __future__ import annotations

from pathlib import Path

from kvr.config import Config, load_config
from kvr.fuzzing.mutator import Mutator
from kvr.targets import available_targets, create_target
from kvr.targets.base import StubTarget
from kvr.triage import analyzer
from kvr.triage.crash import Crash


def test_default_config_valid():
    cfg = Config()
    assert cfg.target.os == "linux"
    assert cfg.fuzzing.iterations > 0


def test_example_config_loads():
    example = Path("config/config.example.yaml")
    if example.exists():
        cfg = load_config(example)
        assert cfg.engagement.name


def test_targets_registered():
    names = available_targets()
    assert {"linux", "windows", "stub"} <= set(names)


def test_stub_target_never_crashes():
    target = create_target("stub", Config())
    target.setup()
    assert isinstance(target, StubTarget)
    result = target.execute(b"AAAA")
    assert result.crashed is False


def test_mutator_is_reproducible():
    m1 = Mutator(seed=42, max_size=64)
    m2 = Mutator(seed=42, max_size=64)
    assert m1.mutate(b"hello") == m2.mutate(b"hello")


def test_dry_run_engine(tmp_path):
    from kvr.core.session import Session

    cfg = Config()
    cfg.paths.workdir = str(tmp_path / "work")
    cfg.paths.corpus = str(tmp_path / "corpus")
    cfg.paths.crashes = str(tmp_path / "crashes")
    cfg.paths.reports = str(tmp_path / "reports")
    cfg.fuzzing.iterations = 50

    session = Session(cfg)
    target = session.build_target("stub")
    engine = session.build_engine(target, dry_run=True)
    stats = engine.run()
    assert stats.executions == 50
    assert stats.crashes == 0


def test_severity_classification():
    assert analyzer.classify_severity("KASAN: use-after-free in foo") == "critical"
    assert analyzer.classify_severity("general protection fault") == "high"
    assert analyzer.classify_severity("NULL pointer deref at 0x0") == "medium"
    assert analyzer.classify_severity("nothing interesting") == "unknown"


def test_dedup_hash_ignores_addresses():
    base = {"id": "x", "os": "linux", "target": "t", "input_size": 1}
    a = analyzer.analyze(Crash(output="oops at 0x1111", **base))
    b = analyzer.analyze(Crash(output="oops at 0x2222", **base))
    assert a.dedup_hash == b.dedup_hash
