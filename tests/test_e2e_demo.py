"""End-to-End-Test der gesamten Pipeline gegen das simulierte Vuln-Target.

Fuzzing (coverage-gefuehrt, mit Dictionary) -> Crash finden und speichern ->
Triage (Severity) -> Report. Beweist, dass die Bausteine zusammenspielen, ohne
dass ein echter Kernel/eine VM noetig ist.
"""

from __future__ import annotations

from kvr.config import Config
from kvr.fuzzing.engine import FuzzEngine
from kvr.reporting.report import write_report
from kvr.targets.demo import DemoVulnTarget
from kvr.triage import analyzer


def test_demo_pipeline_finds_triages_and_reports(tmp_path):
    cfg = Config()
    cfg.fuzzing.seed = 1            # deterministisch
    cfg.fuzzing.iterations = 20000  # grosszuegig; Bug wird i.d.R. << 5000 gefunden
    cfg.fuzzing.max_input_size = 64

    crashes_dir = tmp_path / "crashes"
    corpus_dir = tmp_path / "corpus"
    reports_dir = tmp_path / "reports"

    # 1) Fuzzing findet den eingebauten Bug.
    engine = FuzzEngine(
        target=DemoVulnTarget(cfg),
        config=cfg.fuzzing,
        crashes_dir=crashes_dir,
        corpus_dir=corpus_dir,
    )
    stats = engine.run()
    assert stats.crashes >= 1
    assert stats.coverage == 6          # alle Kanten des Demo-Handlers erreicht
    assert list(crashes_dir.glob("*.json"))

    # 2) Triage stuft den KASAN-artigen Crash als kritisch ein.
    crashes = analyzer.triage_dir(crashes_dir, dedup=True, min_severity="low")
    assert crashes
    assert crashes[0].severity == "critical"

    # 3) Report wird erzeugt.
    report_path = write_report(crashes[0], cfg.engagement, reports_dir)
    assert report_path.exists()
    assert "KASAN" in report_path.read_text(encoding="utf-8")


def test_demo_crash_dedup_saves_single_crash(tmp_path):
    cfg = Config()
    cfg.fuzzing.seed = 1
    cfg.fuzzing.iterations = 20000
    cfg.fuzzing.max_input_size = 64

    engine = FuzzEngine(
        target=DemoVulnTarget(cfg),
        config=cfg.fuzzing,
        crashes_dir=tmp_path / "crashes",
        corpus_dir=tmp_path / "corpus",
    )
    stats = engine.run()
    # Trotz vieler re-crashender Mutanten nur ein eindeutiger Crash gespeichert.
    assert stats.crashes == 1
    assert len(list((tmp_path / "crashes").glob("*.json"))) == 1
