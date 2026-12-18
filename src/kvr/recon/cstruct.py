"""C-Structs aus Treiber-Quellen grob parsen.

Liefert drei Dinge fuer die Recon-Pipeline:

* ``struct_sizes`` – Typname -> Byte-Groesse, damit ``_IO*(..., T)`` die
  ``size``-Komponente bekommt (s. ``ioctl.py``).
* ``descriptor_struct`` – ordnet die Felder des ioctl-Deskriptor-Structs der
  kvr-Vokabel ``[in_ptr, in_len, out_ptr, out_len, pad]`` zu (indirekter
  ioctl-Modus, s. ``config.LinuxTargetConfig.ioctl_struct``).
* ``to_field_specs`` – leitet aus einem Eingabe-Struct ein feldbewusstes
  Mutator-Layout ab (``config.FieldSpec``-Vokabel: u8/u16/u32/u64/len/bytes),
  s. ``fuzzing/structure.py``.

Bewusst ein pragmatischer Regex-Parser (kein vollstaendiger C-Parser): er deckt
die ueblichen Deskriptor-/Eingabe-Structs ab. Mehrdeutiges wird ausgelassen,
nicht geraten.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# Primitive C-Typen -> Byte-Groesse (LP64, wie x86-64-Linux).
_TYPE_SIZES: dict[str, int] = {
    "char": 1, "signed char": 1, "unsigned char": 1, "__u8": 1, "u8": 1,
    "uint8_t": 1, "int8_t": 1, "bool": 1, "_Bool": 1,
    "short": 2, "unsigned short": 2, "__u16": 2, "u16": 2,
    "uint16_t": 2, "int16_t": 2,
    "int": 4, "unsigned": 4, "unsigned int": 4, "__u32": 4, "u32": 4,
    "uint32_t": 4, "int32_t": 4,
    "long": 8, "unsigned long": 8, "long long": 8, "unsigned long long": 8,
    "__u64": 8, "u64": 8, "uint64_t": 8, "int64_t": 8,
    "size_t": 8, "ssize_t": 8, "intptr_t": 8, "uintptr_t": 8,
}
_WIDTH_TO_INT = {1: "u8", 2: "u16", 4: "u32", 8: "u64"}


@dataclass
class CField:
    name: str
    ctype: str          # normalisierter Typ (ohne name/array)
    size: int           # Byte-Groesse dieses Feldes (Array eingerechnet)
    is_pointer: bool
    array_len: int | None = None


def size_of_ctype(ctype: str) -> int | None:
    """Byte-Groesse eines primitiven C-Typs (ohne Zeiger/Array). Zeiger = 8."""
    t = re.sub(r"\s+", " ", ctype.strip())
    t = re.sub(r"^(const|volatile)\s+", "", t)
    if t.endswith("*"):
        return 8
    return _TYPE_SIZES.get(t)


def _normalize(decl_type: str) -> str:
    return re.sub(r"\s+", " ", decl_type.strip())


def _find_struct_body(text: str, name: str | None) -> str | None:
    """Rumpf ``{...}`` eines Structs finden (per Tag, Typedef-Alias oder erstes)."""
    for pat in _struct_patterns(name):
        m = re.search(pat, text)
        if m:
            brace = text.find("{", m.start())  # erste '{' im Treffer
            if brace != -1:
                return _balanced(text, brace)
    return None


def _struct_patterns(name: str | None) -> list[str]:
    if name:
        esc = re.escape(name)
        return [
            rf"typedef\s+struct\s+\w*\s*\{{[^}}]*\}}\s*{esc}\b",  # typedef ... } Alias;
            rf"struct\s+{esc}\s*\{{",                              # struct Name {
            rf"typedef\s+struct\s+{esc}\s*\{{",                    # typedef struct Name {
        ]
    return [r"typedef\s+struct\s+\w*\s*\{", r"struct\s+\w+\s*\{"]


def _balanced(text: str, open_idx: int) -> str | None:
    """Inhalt zwischen passenden geschweiften Klammern ab ``open_idx`` ('{')."""
    depth = 0
    for i in range(open_idx, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : i]
    return None


def parse_struct(text: str, name: str | None = None) -> list[CField]:
    """Felder eines Structs (per Name, sonst des ersten) als :class:`CField`."""
    body = _find_struct_body(text, name)
    if body is None:
        return []
    fields: list[CField] = []
    for raw in body.split(";"):
        member = raw.strip()
        if not member or member.startswith("//"):
            continue
        # Kommentare am Zeilenende entfernen.
        member = re.sub(r"/\*.*?\*/", "", member).strip()
        member = re.sub(r"//.*$", "", member).strip()
        if not member:
            continue
        m = re.match(
            r"^(?P<type>[\w\s]+?)\s*(?P<ptr>\**)\s*(?P<name>\w+)"
            r"\s*(?:\[\s*(?P<arr>\w+)\s*\])?$",
            member,
        )
        if not m:
            continue
        ctype = _normalize(m.group("type"))
        is_ptr = bool(m.group("ptr"))
        arr = m.group("arr")
        array_len = None
        if arr is not None:
            try:
                array_len = int(arr, 0)
            except ValueError:
                array_len = None
        base = 8 if is_ptr else (size_of_ctype(ctype) or 0)
        size = base * (array_len if array_len is not None else 1)
        fields.append(CField(
            name=m.group("name"), ctype=ctype + ("*" if is_ptr else ""),
            size=size, is_pointer=is_ptr, array_len=array_len,
        ))
    return fields


def struct_size(fields: list[CField]) -> int:
    """Grobe Struct-Groesse: Summe der Feldgroessen (ohne Padding/Alignment).

    Fuer die typischen Deskriptor-Structs (nur 8-Byte-Felder) exakt.
    """
    return sum(f.size for f in fields)


def struct_sizes(text: str) -> dict[str, int]:
    """Alle (benannten) Structs im Text -> Byte-Groesse, inkl. Typedef-Alias."""
    sizes: dict[str, int] = {}
    # struct TAG { ... }  und  typedef struct [TAG] { ... } ALIAS;
    for m in re.finditer(r"struct\s+(\w+)\s*\{", text):
        body = _balanced(text, m.end() - 1)
        if body is not None:
            sizes[m.group(1)] = struct_size(parse_struct("struct X{" + body + "};"))
    for m in re.finditer(r"typedef\s+struct\s+(\w*)\s*\{", text):
        body = _balanced(text, m.end() - 1)
        if body is None:
            continue
        size = struct_size(parse_struct("struct X{" + body + "};"))
        tag = m.group(1)
        if tag:
            sizes[tag] = size
        # Alias hinter der schliessenden Klammer.
        close = text.find("}", m.end())
        if close != -1:
            alias = re.match(r"\s*(\w+)", text[close + 1 :])
            if alias:
                sizes[alias.group(1)] = size
    return sizes


# -- Zuordnungen fuer die Config -------------------------------------------
def descriptor_struct(fields: list[CField]) -> list[str]:
    """Felder -> kvr-``ioctl_struct``-Vokabel ``[in_ptr,in_len,out_ptr,out_len,pad]``.

    Heuristik ueber Feldnamen + Typ: ein Zeiger mit ``in``/``input`` im Namen ->
    ``in_ptr``, eine Ganzzahl mit ``in``/``input`` -> ``in_len`` (analog out).
    Nur sinnvoll, wenn das Struct wie ein {in_ptr,in_len,out_ptr,out_len}-
    Deskriptor aussieht; sonst ``[]`` (kvr bleibt dann beim inline-Modus).
    """
    out: list[str] = []
    for f in fields:
        low = f.name.lower()
        is_in = "in" in low or "input" in low
        is_out = "out" in low or "output" in low
        if f.is_pointer:
            out.append("in_ptr" if is_in or not is_out else "out_ptr")
        elif f.ctype.rstrip("*") in ("size_t", "u64", "__u64", "unsigned long",
                                     "uint64_t", "int", "u32", "__u32",
                                     "uint32_t", "unsigned int", "size"):
            out.append("in_len" if is_in or not is_out else "out_len")
        else:
            out.append("pad")
    # Nur akzeptieren, wenn mindestens ein Zeiger + eine Laenge dabei sind.
    if "in_ptr" not in out and "out_ptr" not in out:
        return []
    return out


def to_field_specs(fields: list[CField]) -> list[dict[str, object]]:
    """Eingabe-Struct -> feldbewusstes Mutator-Layout (``config.FieldSpec``-Dicts).

    Ganzzahlen werden zu ``u8/u16/u32/u64``; ein Ganzzahlfeld, dessen Name auf
    eine Laenge hindeutet (``len``/``size``/``count``) und dem ein Puffer folgt,
    wird zu einem ``len``-Feld ``of`` diesem Puffer (haelt der Mutator
    konsistent). Ein abschliessendes Byte-Array/der Rest wird zum variablen
    ``bytes``-Feld (Ueberlauf-Treiber).
    """
    specs: list[dict[str, object]] = []
    n = len(fields)
    for i, f in enumerate(fields):
        low = f.name.lower()
        looks_len = any(k in low for k in ("len", "size", "count", "nbytes"))
        buffer_follows = i + 1 < n and (
            fields[i + 1].array_len is not None or fields[i + 1].is_pointer
            or "buf" in fields[i + 1].name.lower() or "data" in fields[i + 1].name.lower()
        )
        if f.array_len is not None and f.ctype.rstrip("*") in ("char", "unsigned char",
                                                               "u8", "__u8", "uint8_t"):
            # char buf[N] -> festes bytes-Feld (oder variabel als letztes Feld).
            if i == n - 1:
                specs.append({"type": "bytes", "name": f.name})
            else:
                specs.append({"type": "bytes", "name": f.name, "size": f.array_len})
            continue
        width = 8 if f.is_pointer else (size_of_ctype(f.ctype) or 0)
        if width in _WIDTH_TO_INT:
            if looks_len and buffer_follows and width in (1, 2, 4, 8):
                specs.append({
                    "type": "len", "name": f.name, "width": width,
                    "of": fields[i + 1].name,
                })
            else:
                specs.append({"type": _WIDTH_TO_INT[width], "name": f.name})
        else:  # unbekannte Breite -> als Platzhalter-Bytes
            specs.append({"type": "bytes", "name": f.name, "size": f.size})
    return specs
