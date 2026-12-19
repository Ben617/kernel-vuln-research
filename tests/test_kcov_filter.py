"""Tests fuer die KCOV-Subsystem-Filterung (kvr.targets._kcov).

Reine Funktionen: PC-Filter und die Ermittlung des Modul-Adressbereichs aus
/sys/module/<name>/sections/.text + /proc/modules (Reader injizierbar).
"""

from __future__ import annotations

from kvr.targets._kcov import _module_core_size, filter_pcs, module_text_range

_PROC_MODULES = (
    "hevd 20480 0 - Live 0xffffffffc0a00000 (O)\n"
    "virtio_net 61440 0 - Live 0xffffffffc0800000\n"
)


def test_filter_pcs_keeps_only_in_range():
    pcs = [0x0FFF, 0x1000, 0x1500, 0x2000, 0x2001]
    assert filter_pcs(pcs, 0x1000, 0x2001) == frozenset({0x1000, 0x1500, 0x2000})


def test_module_core_size_reads_second_column():
    assert _module_core_size(_PROC_MODULES, "hevd") == 20480
    assert _module_core_size(_PROC_MODULES, "virtio_net") == 61440
    assert _module_core_size(_PROC_MODULES, "absent") is None


def test_module_text_range_combines_sections_and_proc():
    files = {
        "/sys/module/hevd/sections/.text": "0xffffffffc0a01000\n",
        "/proc/modules": _PROC_MODULES,
    }
    rng = module_text_range("hevd", read_text=lambda p: files[p])
    assert rng == (0xFFFFFFFFC0A01000, 0xFFFFFFFFC0A01000 + 20480)


def test_module_text_range_none_when_module_absent():
    def reader(path: str) -> str:
        if path.endswith("/sections/.text"):
            raise FileNotFoundError(path)
        return _PROC_MODULES

    assert module_text_range("nope", read_text=reader) is None


def test_module_text_range_none_when_size_missing():
    files = {
        "/sys/module/hevd/sections/.text": "0xffffffffc0a01000\n",
        "/proc/modules": "other 4096 0 - Live 0xffffffffc0b00000\n",
    }
    assert module_text_range("hevd", read_text=lambda p: files[p]) is None
