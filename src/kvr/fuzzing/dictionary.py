"""Dictionary: interessante Byte-Tokens fuer struktur-bewusste Mutation.

Ein Dictionary buendelt wiederkehrende "magische" Werte (bekannte IOCTL-Codes,
Struktur-Konstanten, Grenzwerte), die bei der Mutation gezielt eingestreut
werden. Das bringt den Fuzzer durch Eingangsvalidierungen, an denen rein
zufaellige Bytes scheitern.
"""

from __future__ import annotations

from pathlib import Path

# Haeufige "interessante" Ganzzahlen (Grenzwerte) rund um Zweierpotenzen und
# vorzeichenbehaftete/-lose Grenzen – typische Ausloeser fuer Off-by-one,
# Integer-Overflow und Laengenfehler.
INTERESTING_INTS = (
    0, 1, 2, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128, 255, 256, 511, 512,
    1023, 1024, 4095, 4096, 0x7FFF, 0x8000, 0xFFFF, 0x10000,
    0x7FFFFFFF, 0x80000000, 0xFFFFFFFF,
)


def int_tokens(width: int) -> list[bytes]:
    """INTERESTING_INTS als `width`-Byte-Little-Endian-Tokens (dedupliziert)."""
    mask = (1 << (8 * width)) - 1
    tokens = [(v & mask).to_bytes(width, "little") for v in INTERESTING_INTS]
    return list(dict.fromkeys(tokens))


def parse_token(line: str) -> bytes:
    """Eine Dictionary-Zeile zu Bytes parsen.

    * ``0x222000``  -> 4-Byte-Little-Endian-Integer
    * ``"GET "``    -> ASCII in Anfuehrungszeichen
    * ``deadbeef``  -> rohe Hex-Bytes
    """
    line = line.strip()
    if line[:2] in ("0x", "0X"):
        return int(line, 16).to_bytes(4, "little")
    if len(line) >= 2 and line[0] == line[-1] and line[0] in ("'", '"'):
        return line[1:-1].encode("utf-8")
    return bytes.fromhex(line)


class Dictionary:
    """Geordnete, duplikatfreie Sammlung von Byte-Tokens."""

    def __init__(self, tokens: list[bytes] | None = None) -> None:
        self.tokens: list[bytes] = []
        self.extend(tokens or [])

    def add(self, token: bytes) -> None:
        if token and token not in self.tokens:
            self.tokens.append(bytes(token))

    def extend(self, tokens: list[bytes]) -> None:
        for token in tokens:
            self.add(token)

    def __len__(self) -> int:
        return len(self.tokens)

    @classmethod
    def from_file(cls, path: str | Path) -> Dictionary:
        """Eine Datei laden: ein Token je Zeile; ``#`` und Leerzeilen ignoriert."""
        d = cls()
        for raw in Path(path).read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            d.add(parse_token(line))
        return d
