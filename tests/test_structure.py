"""Tests fuer das feldbewusste Eingabe-Layout (kvr.fuzzing.structure)."""

from __future__ import annotations

import random
import struct

import pytest
from pydantic import ValidationError

from kvr.config import Config, FieldSpec, FuzzingConfig
from kvr.fuzzing.dictionary import Dictionary, int_tokens
from kvr.fuzzing.mutator import Mutator
from kvr.fuzzing.structure import FieldLayout

_INT_TOKENS = {w: int_tokens(w) for w in (1, 2, 4, 8)}


def _layout(*specs: dict) -> FieldLayout:
    return FieldLayout.from_specs([FieldSpec(**s) for s in specs])


# -- Aufbau / Validierung ---------------------------------------------------


def test_from_specs_rejects_two_variable_bytes():
    with pytest.raises(ValueError, match="variables bytes-Feld"):
        _layout({"type": "bytes", "name": "a"}, {"type": "bytes", "name": "b"})


def test_from_specs_len_requires_of():
    with pytest.raises(ValueError, match="erfordert 'of'"):
        _layout({"type": "len"})


def test_from_specs_len_of_must_be_bytes():
    with pytest.raises(ValueError, match="bytes-Feld"):
        _layout({"type": "u32", "name": "x"}, {"type": "len", "of": "x"})


def test_from_specs_len_of_unknown():
    with pytest.raises(ValueError, match="kein benanntes Feld"):
        _layout({"type": "len", "of": "missing"}, {"type": "bytes", "name": "body"})


# -- Parsen / Serialisieren -------------------------------------------------


def test_parse_serialize_roundtrip_fixed_and_variable():
    layout = _layout(
        {"type": "len", "name": "n", "of": "body", "width": 4},
        {"type": "bytes", "name": "body"},
        {"type": "u16", "name": "flags"},
    )
    data = struct.pack("<I", 3) + b"abc" + struct.pack("<H", 0x1234)
    values = layout.parse(data)
    assert [bytes(v) for v in values] == [struct.pack("<I", 3), b"abc", struct.pack("<H", 0x1234)]
    assert layout.serialize(values) == data


def test_parse_pads_short_fixed_fields():
    layout = _layout({"type": "u64", "name": "x"})
    values = layout.parse(b"\x01\x02")
    assert bytes(values[0]) == b"\x01\x02" + b"\x00" * 6


def test_fix_lengths_sets_len_to_body_size():
    layout = _layout(
        {"type": "len", "name": "n", "of": "body", "width": 4},
        {"type": "bytes", "name": "body"},
    )
    values = layout.parse(struct.pack("<I", 0) + b"hello")
    layout.fix_lengths(values)
    assert struct.unpack("<I", bytes(values[0]))[0] == 5


# -- Mutation ---------------------------------------------------------------


def test_mutate_keeps_fixed_layout_size():
    # Zwei feste u64-Felder -> Gesamtlaenge bleibt immer 16 Byte.
    layout = _layout({"type": "u64", "name": "what"}, {"type": "u64", "name": "where"})
    rng = random.Random(42)
    data = b"\x00" * 16
    for _ in range(200):
        data = layout.mutate(
            data, rng, int_tokens=_INT_TOKENS, dictionary_tokens=[], max_size=4096
        )
        assert len(data) == 16


def test_mutate_respects_max_size():
    layout = _layout(
        {"type": "len", "name": "n", "of": "body", "width": 4},
        {"type": "bytes", "name": "body"},
    )
    rng = random.Random(7)
    data = struct.pack("<I", 0)
    for _ in range(300):
        data = layout.mutate(
            data, rng, int_tokens=_INT_TOKENS, dictionary_tokens=[], max_size=64
        )
        assert len(data) <= 64
        assert len(data) >= 4  # das len-Feld bleibt erhalten


def test_mutate_can_grow_variable_field():
    layout = _layout({"type": "bytes", "name": "body"})
    rng = random.Random(1)
    data = b""
    grew = False
    for _ in range(300):
        data = layout.mutate(
            data, rng, int_tokens=_INT_TOKENS, dictionary_tokens=[], max_size=1024
        )
        if len(data) > 100:
            grew = True
            break
    assert grew  # das variable Feld waechst ueber die Zeit


# -- Integration mit Mutator / Config ---------------------------------------


def test_mutator_uses_structure():
    layout = _layout({"type": "u32", "name": "a"}, {"type": "u32", "name": "b"})
    mut = Mutator(seed=3, max_size=256, dictionary=Dictionary(), structure=layout)
    out = mut.mutate(b"\x00" * 8)
    assert isinstance(out, bytes)
    assert len(out) <= 256


def test_config_structure_valid_loads():
    cfg = Config(
        fuzzing=FuzzingConfig(
            structure=[
                FieldSpec(type="len", name="n", of="body", width=4),
                FieldSpec(type="bytes", name="body"),
            ]
        )
    )
    assert len(cfg.fuzzing.structure) == 2


def test_config_structure_invalid_rejected():
    with pytest.raises(ValidationError):
        FuzzingConfig(structure=[FieldSpec(type="len", of="missing")])
