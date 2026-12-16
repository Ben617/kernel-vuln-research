"""Eingabe-Mutation.

Einfache, generische Byte-Mutatoren als Ausgangspunkt. Spaeter ersetzbar durch
struktur-/grammatik-bewusste Mutation (z.B. fuer ioctl-Strukturen oder
Syscall-Argumente).
"""

from __future__ import annotations

import random


class Mutator:
    """Byte-orientierter Mutator mit deterministischem Seed."""

    def __init__(self, seed: int = 0, max_size: int = 4096) -> None:
        # seed=0 -> zufaellig, sonst reproduzierbar.
        self.rng = random.Random(seed or None)
        self.max_size = max_size

    def mutate(self, data: bytes) -> bytes:
        """Eine zufaellige Mutationsstrategie auf `data` anwenden."""
        if not data:
            return self.random_bytes()
        strategy = self.rng.choice(
            (self._bit_flip, self._byte_set, self._truncate, self._extend)
        )
        return strategy(bytearray(data))

    def random_bytes(self) -> bytes:
        n = self.rng.randint(1, self.max_size)
        return bytes(self.rng.getrandbits(8) for _ in range(n))

    # -- Strategien --------------------------------------------------------
    def _bit_flip(self, buf: bytearray) -> bytes:
        pos = self.rng.randrange(len(buf))
        buf[pos] ^= 1 << self.rng.randrange(8)
        return bytes(buf)

    def _byte_set(self, buf: bytearray) -> bytes:
        pos = self.rng.randrange(len(buf))
        # Interessante Grenzwerte bevorzugen.
        buf[pos] = self.rng.choice((0x00, 0x01, 0x7F, 0x80, 0xFF, self.rng.getrandbits(8)))
        return bytes(buf)

    def _truncate(self, buf: bytearray) -> bytes:
        return bytes(buf[: self.rng.randint(0, len(buf))])

    def _extend(self, buf: bytearray) -> bytes:
        extra = self.rng.randint(1, max(1, self.max_size - len(buf)))
        buf.extend(self.rng.getrandbits(8) for _ in range(extra))
        return bytes(buf[: self.max_size])
