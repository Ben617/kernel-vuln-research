"""Tests fuer die aufbereiteten Reports (kvr.reporting.report).

Deckt die Auto-Abschnitte, den Recon-Querverweis und den Uebersichts-Report ab.
"""

from __future__ import annotations

from kvr.config import EngagementConfig
from kvr.recon.heuristics import Finding
from kvr.reporting.report import render_report, render_summary
from kvr.triage.classifier import Assessment, InputProfile
from kvr.triage.crash import Crash

_ENG = EngagementConfig(name="demo-prog", authorization="eigene VM", scope_notes="nur Lab")


def _crash(**kw) -> Crash:
    ip = InputProfile(size=204, selector=0x00000002, looks_structured=True,
                      entropy=0.2, printable_ratio=0.9, max_run=200)
    a = Assessment(
        cause=kw.pop("cause", "stack-out-of-bounds"),
        mechanism="sanitizer-report", access="write", access_size=512,
        region="stack", fault_function=kw.pop("func", "trigger_buffer_overflow_stack"),
        input_profile=ip, confidence="high",
    )
    c = Crash(id=kw.pop("id", "c1"), os="linux", target="hevd",
              output=kw.pop("output", "BUG: KASAN: stack-out-of-bounds in trigger_x+0x1a/0x30"),
              input_size=204)
    c.severity = kw.pop("severity", "high")
    c.exploitability = kw.pop("exploitability", "EXPLOITABLE")
    c.dedup_hash = kw.pop("dedup", "abc123")
    c.assessment = a
    return c


def test_report_fills_summary_and_impact():
    md = render_report(_crash(), _ENG)
    # Keine leeren Platzhalter mehr.
    assert "<!-- Kurze Beschreibung" not in md
    assert "<!-- DoS / LPE" not in md
    # Zusammenfassung nennt Bug-Klasse + Funktion; Auswirkung nennt LPE (Stack).
    assert "stack-out-of-bounds" in md
    assert "trigger_buffer_overflow_stack" in md
    assert "LPE" in md
    assert "Severity-Begruendung" in md


def test_report_trigger_decode():
    md = render_report(_crash(), _ENG)
    # Selektor-Byte 0 (0x02) wird aufbereitet.
    assert "Selektor" in md and "0x00000002" in md


def test_report_recon_xref_matches_function():
    findings = [
        Finding("copy_from_user", "Nutzergesteuerte Kopie.", 286,
                "copy_from_user(buf, arg, len)", function="trigger_buffer_overflow_stack"),
        Finding("unsafe-copy", "memcpy.", 50, "memcpy(a,b,c)", function="andere_funktion"),
    ]
    md = render_report(_crash(func="trigger_buffer_overflow_stack"), _ENG, findings)
    assert "Recon-Querverweis" in md
    assert "Zeile 286" in md
    # Nur Zeiger der Fehlerfunktion, nicht der anderen.
    assert "andere_funktion" not in md


def test_report_no_xref_without_match():
    findings = [Finding("copy_from_user", "x", 1, "copy_from_user(...)", function="foo")]
    md = render_report(_crash(func="bar"), _ENG, findings)
    assert "Recon-Querverweis" not in md


def test_summary_table_and_counts():
    crashes = [
        _crash(id="c1", severity="critical", cause="stack-out-of-bounds",
               func="trigger_buffer_overflow_stack", dedup="h1"),
        _crash(id="c2", severity="medium", cause="integer-overflow",
               func="trigger_integer_overflow", dedup="h2"),
    ]
    md = render_summary(crashes, _ENG, counts={"h1": 5, "h2": 1})
    assert "Crash-Uebersicht" in md
    assert "Eindeutige Crashes:** 2" in md
    assert "Rohe Crashes gesamt:** 6" in md
    # Tabellenzeilen mit Report-Link und Anzahl.
    assert "[report-c1.md](report-c1.md)" in md
    assert "| 5 |" in md                   # Dedup-Anzahl fuer c1
    # Verteilung nennt beide Klassen.
    assert "stack-out-of-bounds" in md and "integer-overflow" in md


def test_summary_without_counts_defaults_to_one():
    md = render_summary([_crash(id="c9", dedup="z")], _ENG)
    assert "| 1 |" in md
    assert "Rohe Crashes gesamt" not in md
