"""Eingabe-Mutation.

Kombiniert generische Byte-Mutationen mit struktur-bewussten Strategien:
interessante Ganzzahlen an ausgerichteten Offsets sowie das Einstreuen von
Dictionary-Tokens (Magic Values, bekannte Codes). Letzteres bringt den Fuzzer
durch Validierungen, an denen reiner Zufall scheitert.
"""

from __future__ import annotations

import random

from kvr.fuzzing.dictionary import Dictionary, int_tokens
from kvr.fuzzing.structure import FieldLayout


class Mutator:
    """Mutator mit deterministischem Seed und optionalem Dictionary.

    Ist ein ``structure``-Layout gesetzt, wird ueberwiegend feldbewusst mutiert
    (siehe ``kvr.fuzzing.structure``); sonst rein generisch byte-orientiert.
    """

    def __init__(
        self,
        seed: int = 0,
        max_size: int = 4096,
        dictionary: Dictionary | None = None,
        structure: FieldLayout | None = None,
    ) -> None:
        # seed=0 -> zufaellig, sonst reproduzierbar.
        self.rng = random.Random(seed or None)
        self.max_size = max_size
        self.dictionary = dictionary or Dictionary()
        self.structure = structure
        # Interessante Integer-Tokens je Breite vorberechnen.
        self._int_tokens = {w: int_tokens(w) for w in (1, 2, 4, 8)}

    def mutate(self, data: bytes) -> bytes:
        """Eine zufaellige Mutationsstrategie auf `data` anwenden."""
        if not data:
            return self.random_bytes()
        # Mit Layout ueberwiegend feldbewusst, gelegentlich generisch (Robustheit).
        if self.structure is not None and self.rng.random() < 0.8:
            return self.structure.mutate(
                data,
                self.rng,
                int_tokens=self._int_tokens,
                dictionary_tokens=self.dictionary.tokens,
                max_size=self.max_size,
            )
        strategies = [
            self._bit_flip,
            self._byte_set,
            self._truncate,
            self._extend,
            self._set_interesting_int,
        ]
        if len(self.dictionary):
            strategies += [self._dict_overwrite, self._dict_insert]
        strategy = self.rng.choice(strategies)
        return strategy(bytearray(data))

    def random_bytes(self) -> bytes:
        n = self.rng.randint(1, self.max_size)
        return bytes(self.rng.getrandbits(8) for _ in range(n))

    # -- generische Strategien --------------------------------------------
    def _bit_flip(self, buf: bytearray) -> bytes:
        pos = self.rng.randrange(len(buf))
        buf[pos] ^= 1 << self.rng.randrange(8)
        return bytes(buf)

    def _byte_set(self, buf: bytearray) -> bytes:
        pos = self.rng.randrange(len(buf))
        buf[pos] = self.rng.choice((0x00, 0x01, 0x7F, 0x80, 0xFF, self.rng.getrandbits(8)))
        return bytes(buf)

    def _truncate(self, buf: bytearray) -> bytes:
        return bytes(buf[: self.rng.randint(0, len(buf))])

    def _extend(self, buf: bytearray) -> bytes:
        extra = self.rng.randint(1, max(1, self.max_size - len(buf)))
        buf.extend(self.rng.getrandbits(8) for _ in range(extra))
        return bytes(buf[: self.max_size])

    # -- struktur-bewusste Strategien -------------------------------------
    def _set_interesting_int(self, buf: bytearray) -> bytes:
        """Einen Grenzwert als 1/2/4/8-Byte-LE an einem Offset setzen."""
        width = self.rng.choice((1, 2, 4, 8))
        if len(buf) < width:
            return bytes(buf)
        pos = self.rng.randrange(len(buf) - width + 1)
        buf[pos : pos + width] = self.rng.choice(self._int_tokens[width])
        return bytes(buf)

    def _dict_overwrite(self, buf: bytearray) -> bytes:
        """Ein Dictionary-Token an einer Stelle einsetzen (ueberschreibend)."""
        token = self.rng.choice(self.dictionary.tokens)
        if len(buf) < len(token):
            return bytes(buf)
        pos = self.rng.randrange(len(buf) - len(token) + 1)
        buf[pos : pos + len(token)] = token
        return bytes(buf)

    def _dict_insert(self, buf: bytearray) -> bytes:
        """Ein Dictionary-Token an einer Stelle einfuegen (verschiebend)."""
        token = self.rng.choice(self.dictionary.tokens)
        pos = self.rng.randrange(len(buf) + 1)
        buf[pos:pos] = token
        return bytes(buf[: self.max_size])
