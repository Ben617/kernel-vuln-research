"""Tests fuer die Windows-Coverage-Anbindung (WinAFL/DynamoRIO drcov)."""

from __future__ import annotations

import struct
import time

from kvr.targets import _winafl

_HEADER = (
    "DRCOV VERSION: 2\n"
    "DRCOV FLAVOR: drcov\n"
    "Module Table: version 2, count 2\n"
    "Columns: id, base, end, entry, path\n"
    "  0, 0x7ff600000000, 0x7ff600010000, 0x0, C:\\harness.exe\n"
    "  1, 0x7ffabc000000, 0x7ffabc020000, 0x0, C:\\drivers\\mydriver.sys\n"
)


def _drcov(blocks: list[tuple[int, int, int]]) -> bytes:
    """Eine drcov-Datei (Kopf + binaere BB-Tabelle) bauen."""
    body = b"".join(struct.pack("<IHH", start, size, mod) for start, size, mod in blocks)
    header = _HEADER + f"BB Table: {len(blocks)} bbs\n"
    return header.encode("utf-8") + body


BLOCKS = [(0x100, 0x10, 0), (0x200, 0x08, 1), (0x240, 0x08, 1)]


def test_parse_module_table():
    mods = _winafl.parse_module_table(_HEADER)
    assert mods == {0: "C:\\harness.exe", 1: "C:\\drivers\\mydriver.sys"}


def test_module_ids_for_substring_ci():
    mods = _winafl.parse_module_table(_HEADER)
    assert _winafl.module_ids_for(mods, "MyDriver.sys") == {1}
    assert _winafl.module_ids_for(mods, "nope") == set()


def test_parse_drcov_all_blocks():
    cov = _winafl.parse_drcov(_drcov(BLOCKS))
    assert cov == frozenset({(0, 0x100), (1, 0x200), (1, 0x240)})


def test_parse_drcov_filtered_to_module():
    cov = _winafl.parse_drcov(_drcov(BLOCKS), keep_modules={1})
    assert cov == frozenset({(1, 0x200), (1, 0x240)})


def test_parse_drcov_truncated_body_is_safe():
    data = _drcov(BLOCKS)[:-4]  # letzter Eintrag abgeschnitten
    cov = _winafl.parse_drcov(data)
    assert (0, 0x100) in cov and len(cov) == 2


def test_parse_drcov_without_bb_table():
    assert _winafl.parse_drcov(b"DRCOV VERSION: 2\n") == frozenset()


def test_drcov_coverage_reads_latest_once(tmp_path):
    cov = _winafl.DrcovCoverage(str(tmp_path))
    assert cov.collect() is None  # noch keine Datei
    (tmp_path / "a.log").write_bytes(_drcov(BLOCKS))
    first = cov.collect()
    assert first == frozenset({(0, 0x100), (1, 0x200), (1, 0x240)})
    assert cov.collect() is None  # keine neue Datei -> None

    time.sleep(0.01)
    (tmp_path / "b.log").write_bytes(_drcov([(0x300, 0x4, 1)]))
    assert cov.collect() == frozenset({(1, 0x300)})


def test_drcov_coverage_filters_by_target_module(tmp_path):
    cov = _winafl.DrcovCoverage(str(tmp_path), target_module="mydriver.sys")
    (tmp_path / "a.log").write_bytes(_drcov(BLOCKS))
    assert cov.collect() == frozenset({(1, 0x200), (1, 0x240)})
