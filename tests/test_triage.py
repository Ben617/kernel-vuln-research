"""Tests fuer Stack-Hashing-Dedup und Exploitability-Heuristik (triage/analyzer)."""

from __future__ import annotations

from kvr.triage import analyzer
from kvr.triage.crash import Crash


def _crash(output: str, os_name: str = "linux") -> Crash:
    return Crash(id="x", os=os_name, target="t", output=output)


# -- Stack-Frame-Extraktion ------------------------------------------------
def test_extract_frames_from_kasan_header():
    frames = analyzer.extract_frames(
        "KASAN: slab-out-of-bounds in demo_ioctl_handler / Write of size 65"
    )
    assert frames == ["demo_ioctl_handler"]


def test_extract_frames_preserves_call_trace_order():
    text = (
        "general protection fault\n"
        "Call Trace:\n"
        " foo+0x10/0x40\n"
        " bar+0x2a/0x80\n"
        " baz+0x5/0x20\n"
    )
    assert analyzer.extract_frames(text) == ["foo", "bar", "baz"]


def test_extract_frames_windows_module_func():
    assert analyzer.extract_frames("mydriver!DispatchIoctl+0x12") == ["mydriver!dispatchioctl"]


# -- Dedup ueber Stack-Hashing ---------------------------------------------
def test_same_frame_different_addresses_dedupes():
    a = analyzer.analyze(_crash("BUG in handler at 0xffff8800 (len 4096)"))
    b = analyzer.analyze(_crash("BUG in handler at 0xdead1234 (len 128)"))
    assert a.dedup_hash == b.dedup_hash


def test_different_frames_do_not_dedupe():
    a = analyzer.analyze(_crash("oops in alpha_handler"))
    b = analyzer.analyze(_crash("oops in beta_handler"))
    assert a.dedup_hash != b.dedup_hash


def test_same_os_required_for_dedupe():
    a = analyzer.analyze(_crash("in handler", os_name="linux"))
    b = analyzer.analyze(_crash("in handler", os_name="windows"))
    assert a.dedup_hash != b.dedup_hash


def test_fallback_signature_without_frames():
    # Keine Frames -> normalisierte Gesamtsignatur; Zahlen/Adressen egal.
    a = analyzer.analyze(_crash("timeout after 5000 ms"))
    b = analyzer.analyze(_crash("timeout after 9999 ms"))
    assert a.dedup_hash == b.dedup_hash


# -- Exploitability --------------------------------------------------------
def test_write_oob_is_exploitable():
    c = analyzer.analyze(_crash("KASAN: slab-out-of-bounds ... Write of size 65"))
    assert c.exploitability == "EXPLOITABLE"
    assert c.severity == "critical"


def test_read_oob_probably_exploitable():
    c = analyzer.analyze(_crash("KASAN: out-of-bounds Read of size 8 in foo"))
    assert c.exploitability == "PROBABLY_EXPLOITABLE"


def test_null_deref_probably_not_exploitable():
    c = analyzer.analyze(_crash("BUG: kernel NULL pointer dereference in bar"))
    assert c.exploitability == "PROBABLY_NOT_EXPLOITABLE"


def test_unknown_when_no_rule_matches():
    c = analyzer.analyze(_crash("etwas ganz Unspezifisches"))
    assert c.exploitability == "UNKNOWN"


def test_extract_frames_skips_kasan_prose_range():
    # "user-memory-access in range [0x..]" ist Prosa; der echte Frame ist die
    # RIP-Zeile mit +0x-Offset.
    text = (
        "KASAN: probably user-memory-access in range [0x00000000015cb2f0-0x..7]\n"
        "RIP: 0010:trigger_arbitrary_write+0x39/0x180 [hevd]\n"
    )
    assert analyzer.extract_frames(text) == ["trigger_arbitrary_write"]
