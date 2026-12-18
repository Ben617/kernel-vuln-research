"""Tests fuer das Linux-Target.

Die echten ioctl/syscall/procfs-Pfade laufen nur unter Linux; hier werden die
plattformunabhaengigen Teile (Crash-Signatur-Scan, Arg-Dekodierung) sowie das
Verhalten von setup() auf Nicht-Linux geprueft.
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

from kvr.config import Config, LinuxTargetConfig, load_config
from kvr.targets import create_target
from kvr.targets.linux import (
    LinuxTarget,
    decode_syscall_args,
    extract_crash_reports,
    pack_ioctl_struct,
    scan_for_crash,
)


def test_create_linux_target():
    target = create_target("linux", Config())
    assert isinstance(target, LinuxTarget)
    assert target.os_name == "linux"


def test_scan_detects_kasan():
    log = "random noise\n[  12.3] BUG: KASAN: use-after-free in foo+0x10\nmore"
    hit = scan_for_crash(log)
    assert hit is not None
    assert "kasan" in hit.lower()


def test_scan_detects_panic():
    assert scan_for_crash("Kernel panic - not syncing") is not None


def test_scan_no_false_positive():
    assert scan_for_crash("[ok] usb 1-1: new high-speed device") is None
    assert scan_for_crash("") is None


def test_extract_crash_reports_multiline_block():
    log = (
        "[ 1.0] boot ok\n"
        "[ 5.0] BUG: KASAN: stack-out-of-bounds in hevd_ioctl+0x1a/0x80\n"
        "[ 5.1] Write of size 520 at addr ffff888000001234\n"
        "[ 5.2] Call Trace:\n"
        "[ 5.3]  hevd_ioctl+0x1a/0x80\n"
        "[ 5.4]  __x64_sys_ioctl+0x90/0xd0\n"
        "[ 9.0] back to normal\n"
    )
    reports = extract_crash_reports(log, max_lines=5)
    assert len(reports) == 1
    # Mehrzeiliger Block inkl. Call-Trace (nicht nur die Signaturzeile).
    assert "KASAN" in reports[0]
    assert "Call Trace" in reports[0]
    assert "__x64_sys_ioctl" in reports[0]


def test_extract_crash_reports_dedups_repeats():
    # Gleicher Report mit anderen Adressen/Zahlen -> ein Eintrag (Normalisierung).
    one = (
        "BUG: KASAN: stack-out-of-bounds in hevd+0x{a}\n"
        "Write of size {n} at addr ffff8880000{a}\n"
    )
    log = one.format(a="11", n="520") + "\nidle\n" + one.format(a="ffaa", n="600")
    reports = extract_crash_reports(log, max_lines=2)
    assert len(reports) == 1


def test_extract_crash_reports_multiple_distinct():
    log = (
        "BUG: KASAN: stack-out-of-bounds in a_func+0x1\n"
        "idle line\n"
        "general protection fault in b_func+0x2\n"
    )
    reports = extract_crash_reports(log, max_lines=1)
    assert len(reports) == 2


def test_extract_crash_reports_none_on_clean_log():
    assert extract_crash_reports("boot ok\nlogin:\n") == []


def test_decode_syscall_args_count_and_range():
    args = decode_syscall_args(b"\xff" * 64)
    assert len(args) == 6
    # Alle Werte liegen im positiven c_long-Bereich (< 2**63).
    assert all(0 <= a < (1 << 63) for a in args)


def test_decode_syscall_args_little_endian():
    args = decode_syscall_args(b"\x01\x00\x00\x00\x00\x00\x00\x00")
    assert args[0] == 1


@pytest.mark.skipif(sys.platform.startswith("linux"), reason="nur auf Nicht-Linux relevant")
def test_setup_refuses_on_non_linux():
    target = create_target("linux", Config())
    with pytest.raises(RuntimeError, match="nur unter Linux"):
        target.setup()


# -- Indirekter ioctl-Modus (plattformunabhaengig testbar) ------------------


def test_pack_ioctl_struct_hevd_layout():
    desc = pack_ioctl_struct(
        ["in_ptr", "in_len", "out_ptr", "out_len"],
        in_ptr=0x1000,
        in_len=0x20,
        out_ptr=0x2000,
        out_len=0x200,
    )
    assert len(desc) == 32  # 4 Felder x 8 Byte
    assert struct.unpack("<4Q", desc) == (0x1000, 0x20, 0x2000, 0x200)


def test_pack_ioctl_struct_order_and_pad():
    desc = pack_ioctl_struct(
        ["in_len", "pad", "in_ptr"],
        in_ptr=0xAABB,
        in_len=7,
        out_ptr=0x0,
        out_len=0x0,
    )
    assert struct.unpack("<3Q", desc) == (7, 0, 0xAABB)


def test_pack_ioctl_struct_rejects_unknown_field():
    with pytest.raises(ValueError, match="ioctl_struct-Feld"):
        pack_ioctl_struct(["bogus"], in_ptr=0, in_len=0, out_ptr=0, out_len=0)


def test_select_ioctl_request_positive_list():
    target = create_target("linux", Config())
    assert isinstance(target, LinuxTarget)
    target.ioctl_requests = [0xC0206800, 0xC0206802]
    # Payload-Byte 0 waehlt den Code; der ganze Payload bleibt arg.
    request, arg = target._select_ioctl_request(b"\x01rest")
    assert request == 0xC0206802
    assert arg == b"\x01rest"


def test_select_ioctl_request_from_payload():
    target = create_target("linux", Config())
    assert isinstance(target, LinuxTarget)
    target.ioctl_requests = []
    request, arg = target._select_ioctl_request(b"\x02\x68\x20\xc0tail")
    assert request == 0xC0206802
    assert arg == b"tail"


def test_config_indirect_requires_struct():
    with pytest.raises(ValidationError, match="ioctl_arg=indirect"):
        LinuxTargetConfig(interface="ioctl", ioctl_arg="indirect")


def test_hevd_example_config_loads():
    cfg = load_config(Path("config/config.hevd-linux.example.yaml"))
    lc = cfg.target.linux
    assert lc.device == "/dev/HackSysExtremeVulnerableDriver"
    assert lc.ioctl_arg == "indirect"
    assert lc.ioctl_struct == ["in_ptr", "in_len", "out_ptr", "out_len"]
    assert 0xC0206800 in lc.ioctl_requests
    assert cfg.fuzzing.max_input_size > 512  # ueber BUFFER_SIZE
