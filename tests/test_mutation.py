"""Tests fuer Dictionary und struktur-bewusste Mutation."""

from __future__ import annotations

from kvr.fuzzing.dictionary import Dictionary, int_tokens, parse_token
from kvr.fuzzing.mutator import Mutator


def test_parse_token_forms():
    assert parse_token("0x222000") == (0x222000).to_bytes(4, "little")
    assert parse_token("deadbeef") == bytes.fromhex("deadbeef")
    assert parse_token('"GET "') == b"GET "


def test_int_tokens_width_and_values():
    t4 = int_tokens(4)
    assert b"\xff\xff\xff\xff" in t4
    assert b"\x00\x00\x00\x00" in t4
    assert all(len(t) == 4 for t in t4)


def test_dictionary_dedupe_and_from_file(tmp_path):
    d = Dictionary([b"AB", b"AB", b"CD"])
    assert len(d) == 2

    f = tmp_path / "dict.txt"
    f.write_text("# Kommentar\n0x222000\n\ndeadbeef\n\"GET \"\n", encoding="utf-8")
    loaded = Dictionary.from_file(f)
    assert (0x222000).to_bytes(4, "little") in loaded.tokens
    assert bytes.fromhex("deadbeef") in loaded.tokens
    assert b"GET " in loaded.tokens


def test_dict_overwrite_places_token():
    m = Mutator(seed=1, dictionary=Dictionary([b"ABCD"]))
    out = m._dict_overwrite(bytearray(b"xxxxxxxx"))
    assert b"ABCD" in out
    assert len(out) == 8


def test_dict_insert_grows_and_respects_max():
    m = Mutator(seed=1, max_size=10, dictionary=Dictionary([b"ABCD"]))
    out = m._dict_insert(bytearray(b"xxxxxxxx"))
    assert len(out) <= 10


def test_set_interesting_int_keeps_length():
    m = Mutator(seed=1)
    out = m._set_interesting_int(bytearray(b"\x00" * 8))
    assert len(out) == 8


def test_mutate_reproducible_with_dictionary():
    d1 = Dictionary([b"\xd0\xba", b"\x41"])
    d2 = Dictionary([b"\xd0\xba", b"\x41"])
    a = Mutator(seed=7, max_size=64, dictionary=d1).mutate(b"hello world")
    b = Mutator(seed=7, max_size=64, dictionary=d2).mutate(b"hello world")
    assert a == b


def test_mutate_respects_max_size():
    m = Mutator(seed=3, max_size=16, dictionary=Dictionary([b"ABCD"]))
    for _ in range(200):
        out = m.mutate(b"seeddata")
        assert len(out) <= 16
