"""Tests fuer den HEVD-Seed-Korpus und den seed_dir-Mechanismus.

Prueft (a) dass die versionierten HEVD-Seeds strukturell stimmen (Selektor-Byte
-> erwarteter Handler, plausible Groessen), (b) dass die HEVD-Config sie ueber
``seed_dir`` referenziert und (c) dass die Engine ``seed_dir`` beim Start in den
Korpus uebernimmt.
"""

from __future__ import annotations

from pathlib import Path

from kvr.config import Config, load_config
from kvr.fuzzing.engine import FuzzEngine
from kvr.targets.base import StubTarget

_REPO = Path(__file__).resolve().parents[1]
_SEEDS = _REPO / "seeds" / "hevd"
# ioctl_requests der HEVD-Config, Reihenfolge = Selektor-Index.
_HEVD_CODES = [0xC0206800, 0xC0206802, 0xC0206809, 0xC020680B]


def _seed_files() -> list[Path]:
    return sorted(_SEEDS.glob("*.bin"))


def test_hevd_seeds_present_and_nonempty():
    files = _seed_files()
    assert len(files) == 5
    assert all(f.stat().st_size > 0 for f in files)


def test_hevd_seeds_cover_every_handler():
    # Jeder der vier ioctl-Codes muss von mindestens einem Seed getroffen werden
    # (Byte 0 waehlt ioctl_requests[byte0 % 4]).
    hit = {data[0] % len(_HEVD_CODES) for data in (f.read_bytes() for f in _seed_files())}
    assert hit == {0, 1, 2, 3}


def test_hevd_seed_shapes():
    by_name = {f.name: f.read_bytes() for f in _seed_files()}
    # Stack-Overflow-Grenzseed liegt genau auf BUFFER_SIZE (512).
    assert len(by_name["stack_boundary.bin"]) == 512
    assert by_name["stack_boundary.bin"][0] % 4 == 0
    # Arbitrary-Write: {What(8), Where(8)} = 16 Byte, Selektor -> index 1.
    assert len(by_name["arbitrary_write.bin"]) == 16
    assert by_name["arbitrary_write.bin"][0] % 4 == 1
    # Uninit-Stack -> index 3.
    assert by_name["uninit_stack.bin"][0] % 4 == 3


def test_hevd_config_references_seed_dir():
    cfg = load_config(_REPO / "config" / "config.hevd-linux.example.yaml")
    assert cfg.fuzzing.seed_dir == "seeds/hevd"
    # seed_dir existiert relativ zur Projektwurzel.
    assert (_REPO / cfg.fuzzing.seed_dir).is_dir()


def test_engine_loads_seed_dir_into_corpus(tmp_path):
    seed_dir = tmp_path / "seeds"
    seed_dir.mkdir()
    (seed_dir / "a.bin").write_bytes(b"\x00seed-a")
    (seed_dir / "b.bin").write_bytes(b"\x01seed-b")
    (seed_dir / "ignored.txt").write_text("nicht geladen")

    cfg = Config()
    cfg.fuzzing.seed_dir = str(seed_dir)
    engine = FuzzEngine(
        target=StubTarget(cfg), config=cfg.fuzzing,
        crashes_dir=tmp_path / "crashes", corpus_dir=tmp_path / "corpus",
    )
    assert engine._seed_dir_inputs() == [b"\x00seed-a", b"\x01seed-b"]
    engine._seed_corpus()
    loaded = engine.corpus.load()
    assert b"\x00seed-a" in loaded and b"\x01seed-b" in loaded


def test_engine_seed_dir_missing_is_noop(tmp_path):
    cfg = Config()
    cfg.fuzzing.seed_dir = str(tmp_path / "does-not-exist")
    engine = FuzzEngine(
        target=StubTarget(cfg), config=cfg.fuzzing,
        crashes_dir=tmp_path / "crashes", corpus_dir=tmp_path / "corpus",
    )
    assert engine._seed_dir_inputs() == []
