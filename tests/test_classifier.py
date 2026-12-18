"""Tests fuer das Bewertungsmodul (classifier): Grund, Art, Fehlereingabe."""

from __future__ import annotations

import json

from kvr.triage import analyzer, classifier
from kvr.triage.crash import Crash

# Ein realistischer KASAN-Report (gekuerzt).
KASAN_OOB = """\
==================================================================
BUG: KASAN: slab-out-of-bounds in vuln_ioctl+0x1a/0x30 [kvr_vuln]
Write of size 200 at addr ffff88810a1b2c40 by task kvr-fuzz/412
CPU: 1 PID: 412 Comm: kvr-fuzz Not tainted 6.1.0-kasan
Call Trace:
 vuln_ioctl+0x1a/0x30 [kvr_vuln]
 __x64_sys_ioctl+0xf0/0x140
The buggy address belongs to the object at ffff88810a1b2c00
 which belongs to the cache kmalloc-64 of size 64
==================================================================
"""

KASAN_UAF = """\
BUG: KASAN: use-after-free in vuln_read+0x44/0x80 [kvr_vuln]
Read of size 8 at addr ffff88810a1b2c40 by task kvr-fuzz/99
Freed by task 99:
 kfree+0x...
"""


# -- Eingabe-Profil --------------------------------------------------------
def test_shannon_entropy_bounds():
    assert classifier.shannon_entropy(b"") == 0.0
    assert classifier.shannon_entropy(b"\x00" * 100) == 0.0
    assert classifier.shannon_entropy(bytes(range(256))) == 8.0


def test_longest_run():
    assert classifier.longest_run(b"") == 0
    assert classifier.longest_run(b"abc") == 1
    assert classifier.longest_run(b"aabbbbc") == 4


def test_profile_input_structured_text():
    p = classifier.profile_input(b"GET /index.html HTTP/1.1\r\n")
    assert p.printable_ratio > 0.7
    assert p.looks_structured is True
    assert p.empty is False


def test_profile_input_selector_from_first_four_bytes():
    p = classifier.profile_input(b"\x01\x00\x00\x00rest")
    assert p.selector == 1
    p2 = classifier.profile_input(b"ab")  # zu kurz fuer Selektor
    assert p2.selector is None


def test_profile_input_random_is_unstructured():
    import os

    p = classifier.profile_input(os.urandom(512))
    assert p.entropy > 6.0
    assert p.looks_structured is False


def test_profile_input_size_without_bytes():
    p = classifier.profile_input(b"", size=128)
    assert p.size == 128 and p.empty is False


# -- Grund (Bug-Klasse) ----------------------------------------------------
def test_classify_cause_variants():
    cases = {
        KASAN_OOB: "slab-out-of-bounds",
        KASAN_UAF: "use-after-free",
        "BUG: KASAN: global-out-of-bounds in foo": "global-out-of-bounds",
        "general protection fault, probably for non-canonical address": "general-protection-fault",
        "BUG: kernel NULL pointer dereference, address: 0000000000000000": "null-ptr-deref",
        "kernel BUG at mm/slub.c:123!": "kernel-bug",
        "INFO: task fuzz:1 blocked for more than 120 seconds. hung task": "hung-task",
        "UBSAN: array-index-out-of-bounds in ...": "undefined-behavior",
        "watchdog: BUG: soft lockup - CPU#0 stuck": "soft-lockup",
        "divide error: 0000 [#1] SMP": "divide-by-zero",
        "WARNING: CPU: 0 PID: 1 at kernel/foo.c": "warning",
        "etwas voellig anderes": "unknown",
    }
    for text, expected in cases.items():
        assert classifier.classify_cause(text) == expected, text[:40]


# -- Art / Mechanismus -----------------------------------------------------
def test_classify_mechanism():
    assert classifier.classify_mechanism(KASAN_OOB) == "sanitizer-report"
    assert classifier.classify_mechanism("kernel BUG at x") == "kernel-assertion"
    assert classifier.classify_mechanism("general protection fault") == "cpu-exception"
    assert classifier.classify_mechanism("hung task blocked") == "hang"


def test_parse_access():
    assert classifier.parse_access(KASAN_OOB) == ("write", 200)
    assert classifier.parse_access(KASAN_UAF) == ("read", 8)
    assert classifier.parse_access("instruction fetch in bad area") == ("exec", None)
    assert classifier.parse_access("no hints here") == ("unknown", None)


def test_classify_region():
    assert classifier.classify_region(KASAN_OOB) == "slab"
    assert classifier.classify_region("stack-out-of-bounds in x") == "stack"
    assert classifier.classify_region("global-out-of-bounds in x") == "global"
    assert classifier.classify_region("NULL pointer dereference") == "null-page"


# -- Gesamt-Klassifizierung ------------------------------------------------
def test_classify_full_with_input_bytes(tmp_path):
    bin_path = tmp_path / "c.bin"
    bin_path.write_bytes(b"\x08\x00\x00\x00" + b"A" * 200)
    crash = Crash(
        id="c", os="linux", target="kvr_vuln", output=KASAN_OOB,
        input_size=204, input_path=bin_path,
    )
    a = classifier.classify(crash)
    assert a.cause == "slab-out-of-bounds"
    assert a.mechanism == "sanitizer-report"
    assert a.access == "write" and a.access_size == 200
    assert a.region == "slab"
    assert a.fault_function == "vuln_ioctl"
    assert a.confidence == "high"
    assert a.input_profile is not None and a.input_profile.selector == 8
    assert "slab-out-of-bounds" in a.summary


def test_classify_reads_kmsg_artifact():
    # Grund steht nur im kmsg-Artefakt, nicht in output.
    crash = Crash(id="c", os="linux", target="t", output="hit",
                  artifacts={"kmsg": KASAN_UAF})
    a = classifier.classify(crash)
    assert a.cause == "use-after-free"


def test_assessment_to_dict_is_json_serializable():
    a = classifier.classify(Crash(id="c", os="linux", target="t", output=KASAN_OOB))
    s = json.dumps(a.to_dict())
    assert "slab-out-of-bounds" in s


# -- Integration: analyze() haengt die Bewertung an ------------------------
def test_analyze_attaches_assessment():
    crash = analyzer.analyze(Crash(id="c", os="linux", target="t", output=KASAN_OOB))
    assert crash.assessment is not None
    assert crash.assessment.cause == "slab-out-of-bounds"


def test_report_contains_classification_section():
    from kvr.config import EngagementConfig
    from kvr.reporting.report import render_report

    crash = analyzer.analyze(Crash(id="c", os="linux", target="t", output=KASAN_OOB))
    md = render_report(crash, EngagementConfig())
    assert "## Klassifizierung" in md
    assert "slab-out-of-bounds" in md
    assert "Fehlereingabe" in md
