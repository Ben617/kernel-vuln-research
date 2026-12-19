"""Tests fuer das Windows-Target.

Die reale DeviceIoControl/ntdll-Ausfuehrung braucht Windows + Treiber; hier
werden die plattformunabhaengigen Bausteine (CTL_CODE, IOCTL-Ableitung,
Timeout-Wrapper, Minidump-Diff) sowie das setup()-Verhalten geprueft.
"""

from __future__ import annotations

import sys
import time

import pytest

from kvr.config import Config
from kvr.targets import create_target
from kvr.targets.windows import (
    MinidumpWatcher,
    WindowsTarget,
    ctl_code,
    derive_ioctl,
    extract_bugchecks,
    run_with_timeout,
)


def test_create_windows_target():
    target = create_target("windows", Config())
    assert isinstance(target, WindowsTarget)
    assert target.os_name == "windows"


def test_ctl_code_known_value():
    # CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
    assert ctl_code(0x22, 0x800) == 0x222000


def test_derive_ioctl_from_payload():
    code, data = derive_ioctl(b"\x00\x20\x22\x00rest", [])
    assert code == 0x00222000
    assert data == b"rest"


def test_derive_ioctl_from_positive_list():
    code, data = derive_ioctl(b"\x01payload", [0xAAA, 0xBBB])
    assert code == 0xBBB            # payload[0]=1 -> Index 1
    assert data == b"\x01payload"


def test_run_with_timeout_returns_value():
    assert run_with_timeout(lambda: "ok", 1.0) == "ok"


def test_run_with_timeout_raises():
    def slow() -> str:
        time.sleep(2.0)
        return "spaet"

    with pytest.raises(TimeoutError):
        run_with_timeout(slow, 0.2)


def test_run_with_timeout_propagates_error():
    def boom() -> str:
        raise ValueError("kaputt")

    with pytest.raises(ValueError, match="kaputt"):
        run_with_timeout(boom, 1.0)


def test_minidump_watcher_detects_new(tmp_path):
    watcher = MinidumpWatcher(str(tmp_path))
    watcher.snapshot()
    assert watcher.new_dumps() == []
    (tmp_path / "010124-1234-01.dmp").write_bytes(b"MDMP")
    assert watcher.new_dumps() == ["010124-1234-01.dmp"]


_BSOD_LOG = """
Loading driver...
*** Fatal System Error: 0x00000139
  (0x0000000000000003,0xFFFFF80012340000,0xFFFFF80012340100,0x0)

DRIVER_OVERRAN_STACK_BUFFER
A driver has overrun a stack-based buffer.
*** STOP: 0x00000139 (0x3,0xdead,0xbeef,0x0)
"""


def test_extract_bugchecks_finds_block():
    reports = extract_bugchecks(_BSOD_LOG)
    assert len(reports) == 1
    assert "DRIVER_OVERRAN_STACK_BUFFER" in reports[0]
    assert reports[0].lower().startswith("*** fatal system error")


def test_extract_bugchecks_dedups_repeats():
    # Zweimal derselbe Bugcheck (andere Adressen) -> ein Report.
    log = _BSOD_LOG + _BSOD_LOG.replace("0x3", "0x7").replace("dead", "cafe")
    assert len(extract_bugchecks(log)) == 1


def test_extract_bugchecks_empty_on_clean_log():
    assert extract_bugchecks("boot ok\nsshd started\nfuzzing...\n") == []


@pytest.mark.skipif(sys.platform == "win32", reason="nur auf Nicht-Windows relevant")
def test_setup_refuses_on_non_windows():
    target = create_target("windows", Config())
    with pytest.raises(RuntimeError, match="nur unter Windows"):
        target.setup()


@pytest.mark.skipif(sys.platform != "win32", reason="nur unter Windows relevant")
def test_setup_requires_driver_symlink():
    target = create_target("windows", Config())  # interface=ioctl, symlink=None
    with pytest.raises(RuntimeError, match="driver_symlink"):
        target.setup()
