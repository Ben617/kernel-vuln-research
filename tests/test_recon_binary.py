"""Tests fuer den Binaer-Extraktor (kvr.recon.binary, Phase 3).

Reine Auswertung (Strings/Immediates -> Codes) ohne echtes ``.ko``/objdump:
der Disassembler wird injiziert, Strings kommen aus echten Bytes.
"""

from __future__ import annotations

from kvr.recon.binary import (
    device_from_strings,
    extract_strings,
    immediates_from_disasm,
    ioctl_codes_from_disasm,
    recon_binary,
)
from kvr.recon.ioctl import decode_ioctl_code, looks_like_ioctl_code

# objdump -d --no-show-raw-insn-artiger Ausschnitt eines ioctl-Handlers.
_DISASM = """
0000000000000000 <hevd_ioctl>:
   0:\tcmp    $0xc0206800,%esi
   6:\tje     40 <hevd_ioctl+0x40>
   8:\tcmp    $0xc0206802,%esi
   e:\tcmp    $0x1,%eax
  12:\tsub    $0xdeadbeef,%rax
"""


def test_decode_ioctl_code_reverses_encoding():
    spec = decode_ioctl_code(0xC0206800)
    assert spec.type_magic == 0x68 and spec.nr == 0 and spec.size == 32
    assert spec.direction == "rw" and spec.code == 0xC0206800


def test_looks_like_ioctl_code_filters_noise():
    assert looks_like_ioctl_code(0xC0206800)
    assert looks_like_ioctl_code(0xC0206802)
    assert not looks_like_ioctl_code(0x1)           # keine Richtung
    assert not looks_like_ioctl_code(0xDEADBEEF)    # Groesse zu gross
    assert not looks_like_ioctl_code(0xFFFFFFFF)


def test_extract_strings_finds_printable_runs():
    raw = b"\x00\x01ab/dev/HackSysExtremeVulnerableDriver\x00\xffxy"
    strings = extract_strings(raw)
    assert any("/dev/HackSys" in s for s in strings)
    # Zu kurze Folgen (< 4) fallen raus.
    assert "xy" not in strings


def test_device_from_strings():
    assert device_from_strings(["noise", "see /dev/foo now", "x"]) == "/dev/foo"
    assert device_from_strings(["kein geraet"]) is None


def test_immediates_and_codes_from_disasm():
    imms = immediates_from_disasm(_DISASM)
    assert 0xC0206800 in imms and 0x1 in imms and 0xDEADBEEF in imms
    codes = [s.code for s in ioctl_codes_from_disasm(_DISASM)]
    # Nur die plausiblen ioctl-Codes bleiben (0x1 und 0xdeadbeef raus).
    assert codes == [0xC0206800, 0xC0206802]


def test_recon_binary_end_to_end(tmp_path):
    ko = tmp_path / "hevd.ko"
    ko.write_bytes(b"ELFjunk\x00/dev/HackSysExtremeVulnerableDriver\x00\x90\x90")
    result = recon_binary(ko, disassemble=lambda _p: _DISASM)
    assert result.device == "/dev/HackSysExtremeVulnerableDriver"
    assert [s.code for s in result.ioctls] == [0xC0206800, 0xC0206802]
    # Binaer-Recon markiert sich als heuristisch.
    assert any("heuristisch" in n.lower() or "heuristische" in n.lower()
               for n in result.notes)


def test_recon_binary_no_codes_when_disasm_empty(tmp_path):
    ko = tmp_path / "stripped.ko"
    ko.write_bytes(b"no strings of interest here")
    result = recon_binary(ko, disassemble=lambda _p: "")
    assert result.ioctls == []
    assert result.device is None
