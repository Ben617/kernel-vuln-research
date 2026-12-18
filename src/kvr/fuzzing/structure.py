"""Feldbewusste Mutation ueber ein optionales Eingabe-Layout.

Ein Layout beschreibt die Eingabe als Folge typisierter Felder (Integer fester
Breite, Laengenfelder, ein variables Bytes-Feld). Damit kann der Mutator gezielt
einzelne Felder veraendern statt nur Bytes zu kippen:

* Integer-Felder bekommen sinnvolle Grenzwerte (interessante Ganzzahlen,
  Dictionary-Tokens) an der richtigen Stelle.
* ``len``-Felder werden konsistent zur Laenge des zugehoerigen ``bytes``-Feldes
  gehalten — ausser das ``len``-Feld ist selbst das Mutationsziel (dann wird ein
  Grenzwert gesetzt, um Laengen-/Puffer-Desync-Bugs zu finden).
* Das variable ``bytes``-Feld ist der Wachstums-/Ueberlauf-Treiber.

Ohne Layout bleibt die generische Byte-Mutation (siehe ``mutator.py``).

Dieses Modul haengt NICHT von ``kvr.config`` ab (um Zyklen zu vermeiden); es
liest nur die Attribute ``type/name/size/of/width`` der uebergebenen Specs.
"""

from __future__ import annotations

import random
from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from kvr.config import FieldSpec

_INT_WIDTHS = {"u8": 1, "u16": 2, "u32": 4, "u64": 8}


@dataclass
class _Field:
    kind: str  # "int" | "len" | "bytes"
    name: str | None
    width: int  # feste Breite in Byte; fuer variables bytes-Feld: -1
    of: str | None = None  # nur len: Name des gemessenen bytes-Feldes


class FieldLayout:
    """Ein geparstes, validiertes Eingabe-Layout."""

    def __init__(self, fields: list[_Field]) -> None:
        self.fields = fields
        self._var_index = next(
            (i for i, f in enumerate(fields) if f.kind == "bytes" and f.width < 0), None
        )
        self._name_to_index = {f.name: i for i, f in enumerate(fields) if f.name}

    # -- Aufbau / Validierung ---------------------------------------------
    @classmethod
    def from_specs(cls, specs: Sequence[FieldSpec]) -> FieldLayout:
        if not specs:
            raise ValueError("Leeres Layout.")
        fields: list[_Field] = []
        var_seen = False
        names = [s.name for s in specs if s.name]
        for spec in specs:
            t = spec.type
            if t in _INT_WIDTHS:
                fields.append(_Field(kind="int", name=spec.name, width=_INT_WIDTHS[t]))
            elif t == "len":
                if spec.width not in (1, 2, 4, 8):
                    raise ValueError(f"len-Feld: ungueltige width={spec.width}.")
                if not spec.of:
                    raise ValueError("len-Feld erfordert 'of' (Name des bytes-Feldes).")
                if spec.of not in names:
                    raise ValueError(f"len.of={spec.of!r} verweist auf kein benanntes Feld.")
                fields.append(_Field(kind="len", name=spec.name, width=spec.width, of=spec.of))
            elif t == "bytes":
                if spec.size is None:
                    if var_seen:
                        raise ValueError("Nur ein variables bytes-Feld (size=None) erlaubt.")
                    var_seen = True
                    fields.append(_Field(kind="bytes", name=spec.name, width=-1))
                else:
                    if spec.size < 0:
                        raise ValueError("bytes-Feld: size darf nicht negativ sein.")
                    fields.append(_Field(kind="bytes", name=spec.name, width=spec.size))
            else:  # pragma: no cover - durch Config-Literal abgesichert
                raise ValueError(f"Unbekannter Feldtyp: {t!r}")

        # 'of' muss auf ein bytes-Feld zeigen.
        kind_by_name = {f.name: f.kind for f in fields if f.name}
        for f in fields:
            if f.kind != "len" or f.of is None:
                continue
            if kind_by_name.get(f.of) != "bytes":
                raise ValueError(f"len.of={f.of!r} muss auf ein bytes-Feld verweisen.")
        return cls(fields)

    # -- Parsen / Serialisieren -------------------------------------------
    def parse(self, data: bytes) -> list[bytearray]:
        """Bytes in Feldwerte zerlegen. Zu kurze Felder werden mit 0 aufgefuellt."""
        fixed_after_var = 0
        if self._var_index is not None:
            fixed_after_var = sum(
                f.width for f in self.fields[self._var_index + 1 :] if f.width > 0
            )
        values: list[bytearray] = []
        pos = 0
        for i, f in enumerate(self.fields):
            if i == self._var_index:
                remaining = len(data) - pos - fixed_after_var
                n = max(0, remaining)
                values.append(bytearray(data[pos : pos + n]))
                pos += n
            else:
                chunk = bytearray(data[pos : pos + f.width])
                if len(chunk) < f.width:
                    chunk.extend(b"\x00" * (f.width - len(chunk)))
                values.append(chunk)
                pos += f.width
        return values

    def serialize(self, values: list[bytearray]) -> bytes:
        return b"".join(bytes(v) for v in values)

    def fix_lengths(self, values: list[bytearray], *, skip: int | None = None) -> None:
        """``len``-Felder konsistent zur Laenge ihres ``of``-Feldes setzen."""
        for i, f in enumerate(self.fields):
            if f.kind != "len" or i == skip or f.of is None:
                continue
            target = self._name_to_index.get(f.of)
            if target is None:
                continue
            n = len(values[target])
            values[i][:] = (n & ((1 << (8 * f.width)) - 1)).to_bytes(f.width, "little")

    # -- Mutation ----------------------------------------------------------
    def mutate(
        self,
        data: bytes,
        rng: random.Random,
        *,
        int_tokens: dict[int, list[bytes]],
        dictionary_tokens: list[bytes],
        max_size: int,
    ) -> bytes:
        """Ein Feld typgerecht mutieren und konsistent serialisieren."""
        values = self.parse(data)
        idx = rng.randrange(len(values))
        field = self.fields[idx]
        skip: int | None = None

        if field.kind in ("int", "len"):
            self._mutate_int(values[idx], field.width, rng, int_tokens, dictionary_tokens)
            if field.kind == "len":
                # Das Laengenfeld wurde absichtlich gesetzt -> nicht ueberschreiben
                # (erzeugt Laengen-/Puffer-Desync).
                skip = idx
        else:
            self._mutate_bytes(values, idx, rng, max_size)

        self.fix_lengths(values, skip=skip)
        return self.serialize(values)[:max_size]

    @staticmethod
    def _mutate_int(
        value: bytearray,
        width: int,
        rng: random.Random,
        int_tokens: dict[int, list[bytes]],
        dictionary_tokens: list[bytes],
    ) -> None:
        choice = rng.random()
        if choice < 0.6 and width in int_tokens:
            token = rng.choice(int_tokens[width])
        elif choice < 0.8 and dictionary_tokens:
            token = rng.choice(dictionary_tokens)
        else:
            token = rng.getrandbits(8 * width).to_bytes(width, "little")
        token = token[:width].ljust(width, b"\x00")
        value[:] = token

    def _mutate_bytes(
        self, values: list[bytearray], idx: int, rng: random.Random, max_size: int
    ) -> None:
        buf = values[idx]
        variable = self.fields[idx].width < 0
        op = rng.random()
        if variable and op < 0.5:
            # Wachsen (Ueberlauf-Treiber) im Rahmen von max_size.
            other = sum(len(v) for j, v in enumerate(values) if j != idx)
            budget = max(0, max_size - other)
            if budget > len(buf):
                extra = rng.randint(1, budget - len(buf))
                buf.extend(rng.getrandbits(8) for _ in range(extra))
        elif variable and op < 0.65 and len(buf) > 0:
            # Schrumpfen.
            buf[:] = buf[: rng.randint(0, len(buf))]
        elif len(buf) > 0:
            # Byte kippen/setzen (feste wie variable Felder).
            pos = rng.randrange(len(buf))
            buf[pos] = rng.choice((0x00, 0x01, 0x7F, 0x80, 0xFF, rng.getrandbits(8)))
