"""Tests fuer die Bug-Heuristiken (kvr.recon.heuristics, Phase 4).

Rein textuell: jedes Muster liefert einen Zeiger, keinen Bug-Beweis.
"""

from __future__ import annotations

from kvr.recon.emit import emit_dict, emit_findings
from kvr.recon.heuristics import _is_user_controlled_size, buffer_sizes, scan_heuristics
from kvr.recon.source import recon_text

_RISKY = """
long hevd_ioctl(struct file *f, unsigned int cmd, unsigned long arg) {
    char buf[512];
    copy_from_user(buf, (void *)arg, len);      // nutzergesteuerte Laenge
    memcpy(dst, buf, n);
    void *p = kmalloc(user_size, GFP_KERNEL);    // Groesse aus User-Space
    void *q = kmalloc(sizeof(struct foo), GFP_KERNEL);  // konstant -> ok
    // copy_from_user(x, y, z);                  // Kommentar -> ignorieren
}
"""


def test_scan_finds_expected_kinds():
    kinds = {f.kind for f in scan_heuristics(_RISKY)}
    assert "copy_from_user" in kinds
    assert "unsafe-copy" in kinds      # memcpy
    assert "fixed-buffer" in kinds     # char buf[512]
    assert "alloc-size" in kinds       # kmalloc(user_size)


def test_comment_lines_ignored():
    findings = scan_heuristics("    // copy_from_user(a, b, c);\n")
    assert findings == []


def test_constant_alloc_not_flagged():
    # sizeof(...) -> nicht nutzergesteuert, kein alloc-size-Treffer.
    findings = scan_heuristics("p = kmalloc(sizeof(struct foo), GFP_KERNEL);\n")
    assert not any(f.kind == "alloc-size" for f in findings)


def test_is_user_controlled_size():
    assert _is_user_controlled_size("len")
    assert _is_user_controlled_size("count * 4")  # Variable im Ausdruck
    assert not _is_user_controlled_size("sizeof(x)")
    assert not _is_user_controlled_size("512")
    assert not _is_user_controlled_size("0x200")


def test_buffer_sizes_extracted():
    findings = scan_heuristics("char a[512];\nchar b[0x40];\nchar c[512];\n")
    assert buffer_sizes(findings) == [0x40, 512]   # dedupliziert + sortiert


def test_recon_text_populates_findings():
    result = recon_text(_RISKY)
    assert result.findings                       # Integration in recon_text
    assert any(f.kind == "copy_from_user" for f in result.findings)


def test_emit_dict_includes_buffer_sizes():
    result = recon_text(_RISKY)
    dict_text = emit_dict(result)
    # Puffergroesse 512 (0x200) und knapp darueber (0x201) landen im Dictionary.
    assert "feste Puffergroessen" in dict_text
    assert "0x200" in dict_text and "0x201" in dict_text


def test_emit_findings_marks_non_proof():
    text = emit_findings(recon_text(_RISKY))
    assert "kein Bug-Beweis" in text.lower() or "kein bug-beweis" in text.lower()


def test_emit_findings_empty():
    assert "Keine" in emit_findings(recon_text("int x = 1;\n"))
