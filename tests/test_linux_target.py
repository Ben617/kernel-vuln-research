"""Tests fuer das Linux-Target.

Die echten ioctl/syscall/procfs-Pfade laufen nur unter Linux; hier werden die
plattformunabhaengigen Teile (Crash-Signatur-Scan, Arg-Dekodierung) sowie das
Verhalten von setup() auf Nicht-Linux geprueft.
"""

from __future__ import annotations

import sys

import pytest

from kvr.config import Config
from kvr.targets import create_target
from kvr.targets.linux import LinuxTarget, decode_syscall_args, scan_for_crash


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
