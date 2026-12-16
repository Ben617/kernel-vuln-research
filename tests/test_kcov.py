"""Tests fuer die KCOV-Logik (plattformunabhaengige Teile)."""

from __future__ import annotations

from kvr.targets._kcov import (
    KCOV_DISABLE,
    KCOV_ENABLE,
    KCOV_INIT_TRACE,
    extract_pcs,
)


def test_ioctl_constants_match_uapi():
    # Werte aus include/uapi/linux/kcov.h (64-bit).
    assert KCOV_INIT_TRACE == 0x80086301
    assert KCOV_ENABLE == 0x6364
    assert KCOV_DISABLE == 0x6365


def test_extract_pcs_basic():
    # words[0] = Anzahl, danach die PCs.
    assert extract_pcs([3, 0xAAAA, 0xBBBB, 0xCCCC, 0, 0]) == [0xAAAA, 0xBBBB, 0xCCCC]


def test_extract_pcs_empty():
    assert extract_pcs([]) == []
    assert extract_pcs([0, 1, 2, 3]) == []


def test_extract_pcs_count_clamped():
    # Zu grosse Anzahl wird auf die Pufferlaenge begrenzt.
    assert extract_pcs([99, 1, 2]) == [1, 2]
