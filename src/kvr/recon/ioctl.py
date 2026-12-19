"""``_IO*``-Makros aus Treiber-Quellen zu ioctl-Request-Codes aufloesen.

Die Linux-ioctl-Kodierung (``include/uapi/asm-generic/ioctl.h``)::

    code = (dir << 30) | (size << 16) | (type << 8) | nr

mit ``dir``: NONE=0, WRITE=1, READ=2, READ|WRITE=3. ``_IOWR('h', 0, T)`` ->
``dir=3``, ``type=0x68``, ``nr=0``, ``size=sizeof(T)``. Fuer HEVD-Linux
(``sizeof == 32``) ergibt das z.B. ``0xC0206800``.

Reine Textfunktionen, damit die Aufloesung ohne echtes Ziel testbar ist.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# dir-Bits je Makro-Variante.
_DIRS = {"_IO": 0, "_IOW": 1, "_IOR": 2, "_IOWR": 3}
_DIR_NAME = {0: "none", 1: "w", 2: "r", 3: "rw"}

# Ein #define, das ein _IO*-Makro einem Namen zuordnet. Der Typ-Parameter kann
# ein Zeichen-Literal ('h') oder eine Zahl sein; der optionale dritte Parameter
# ist der Argumenttyp (dessen sizeof die Groesse liefert).
_MACRO_RE = re.compile(
    r"#\s*define\s+(?P<name>\w+)\s+"
    r"(?P<macro>_IOWR|_IOR|_IOW|_IO)\s*\(\s*"
    r"(?P<type>'.'|0[xX][0-9a-fA-F]+|\d+)\s*,\s*"
    r"(?P<nr>[^,\)]+?)\s*"
    r"(?:,\s*(?P<arg>[^\)]+?)\s*)?\)"
)

# Funktionsartiges Wrapper-Makro um ein _IO*-Makro, z.B.
#   #define IOCTL(NUM) _IOWR('h', NUM, struct hevd_io)
# (das echte HEVD-Idiom). Body ist der _IO*-Aufruf mit Makro-Parametern.
_WRAPPER_DEF_RE = re.compile(
    r"#\s*define\s+(?P<wname>\w+)\s*\(\s*(?P<params>[\w\s,]*?)\s*\)\s+"
    r"(?P<body>_(?:IOWR|IOR|IOW|IO)\s*\([^\n]*\))"
)


@dataclass
class IoctlSpec:
    """Ein aufgeloester ioctl-Request."""

    name: str
    type_magic: int
    nr: int
    size: int
    direction: str  # none|r|w|rw
    code: int
    arg_type: str | None = None  # Argumenttyp (dessen Struct der Deskriptor ist)


def _ioc(direction: int, type_magic: int, nr: int, size: int) -> int:
    return ((direction & 0x3) << 30) | ((size & 0x3FFF) << 16) \
        | ((type_magic & 0xFF) << 8) | (nr & 0xFF)


def parse_int(token: str, defines: dict[str, str] | None = None,
              _depth: int = 0) -> int | None:
    """Ein einfaches Ganzzahl-Token aufloesen.

    Erlaubt: Hex/Dezimal-Literal, Zeichen-Literal (``'h'``), ein benannter
    ``#define`` (aus ``defines``, rekursiv) und einfache ``A + B``/``A | B``-
    Summen/Oders solcher Tokens. Bewusst genuegsam – kein C-Ausdrucks-Parser.
    Gibt ``None`` zurueck, wenn es sich nicht sicher aufloesen laesst.
    """
    if defines is None or _depth > 8:
        defines = defines or {}
    t = token.strip()
    if not t:
        return None
    # Zusammengesetzt: A + B oder A | B (links-nach-rechts).
    for op, fn in (("+", int.__add__), ("|", int.__or__)):
        if op in t:
            acc: int | None = None
            for part in t.split(op):
                val = parse_int(part, defines, _depth + 1)
                if val is None:
                    return None
                acc = val if acc is None else fn(acc, val)
            return acc
    # Zeichen-Literal 'x'.
    m = re.fullmatch(r"'(.)'", t)
    if m:
        return ord(m.group(1))
    # Zahl.
    try:
        return int(t, 0)
    except ValueError:
        pass
    # Benannte Konstante.
    if t in defines and defines[t].strip() != t:
        return parse_int(defines[t], defines, _depth + 1)
    return None


def _resolve_size(arg: str | None, sizes: dict[str, int]) -> int:
    """Groesse aus dem Argumenttyp eines _IO*-Makros bestimmen.

    ``arg`` ist i.d.R. ein Typname (``HEVD_IO``) oder ``sizeof(T)``; dessen
    Groesse kommt aus ``sizes`` (vom Struct-Parser gefuellt). Unbekannt -> 0.
    """
    if not arg:
        return 0
    a = arg.strip()
    m = re.fullmatch(r"sizeof\s*\(\s*([^)]+?)\s*\)", a)
    if m:
        a = m.group(1).strip()
    a = re.sub(r"^(struct|union|const)\s+", "", a).strip()
    from kvr.recon.cstruct import size_of_ctype

    if a in sizes:
        return sizes[a]
    prim = size_of_ctype(a)
    return prim if prim is not None else 0


def decode_ioctl_code(code: int, name: str | None = None) -> IoctlSpec:
    """Einen rohen 32-bit-ioctl-Code in seine Bestandteile zerlegen (Rueckweg).

    Umkehrung von :func:`_ioc` – fuer den Binaer-Extraktor, der fertige Codes aus
    dem Disassembly zieht (dort gibt es keine Makros/Typen mehr).
    """
    code &= 0xFFFFFFFF
    direction = (code >> 30) & 0x3
    return IoctlSpec(
        name=name or f"ioctl_0x{code:08X}",
        type_magic=(code >> 8) & 0xFF,
        nr=code & 0xFF,
        size=(code >> 16) & 0x3FFF,
        direction=_DIR_NAME[direction],
        code=code,
    )


def looks_like_ioctl_code(code: int) -> bool:
    """Heuristik: Sieht ``code`` wie ein Linux-ioctl-Code aus (_IOC-Struktur)?

    Filtert zufaellige Immediate-Werte aus dem Disassembly: eine Richtung muss
    gesetzt sein, die Groesse plausibel (< 4096) und das Typ-Byte druckbar (viele
    Treiber nutzen ein Zeichen wie 'h'). Bewusst konservativ – lieber ein paar
    Codes verpassen als viele Fehltreffer melden.
    """
    if not 0 <= code <= 0xFFFFFFFF:
        return False
    direction = (code >> 30) & 0x3
    size = (code >> 16) & 0x3FFF
    type_magic = (code >> 8) & 0xFF
    return direction != 0 and 0 < size < 0x1000 and 0x20 <= type_magic <= 0x7E


def _strip_comments(text: str) -> str:
    """C-Kommentare entfernen (damit auskommentierte Makros ignoriert werden)."""
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def _expand_wrapper_macros(text: str, def_re: re.Pattern[str] = _WRAPPER_DEF_RE) -> list[str]:
    """``#define NAME IOCTL(2)`` ueber ein Wrapper-Makro zu Makro-Zeilen aufloesen.

    Erkennt ein funktionsartiges Makro, dessen Rumpf ein ``_IO*`` (bzw. mit
    ``def_re=_WIN_WRAPPER_DEF_RE`` ein ``CTL_CODE``) ist
    (``#define IOCTL(NUM) _IOWR('h', NUM, struct hevd_io)``), und ersetzt in jeder
    Verwendung (``#define HEVD_X IOCTL(2)``) die Parameter durch die Argumente.
    Liefert synthetische ``#define``-Zeilen, die der passende Makro-Parser dann
    aufloest. Auskommentierte Zeilen werden ignoriert.
    """
    clean = _strip_comments(text)
    extra: list[str] = []
    for wm in def_re.finditer(clean):
        wname = wm.group("wname")
        params = [p.strip() for p in wm.group("params").split(",") if p.strip()]
        body = wm.group("body")
        if not params:
            continue
        invoke_re = re.compile(
            r"#\s*define\s+(\w+)\s+" + re.escape(wname) + r"\s*\(([^)]*)\)"
        )
        for im in invoke_re.finditer(clean):
            target, raw_args = im.group(1), im.group(2)
            args = [a.strip() for a in raw_args.split(",") if a.strip()]
            if len(args) != len(params):
                continue
            expanded = body
            for param, arg in zip(params, args, strict=True):
                expanded = re.sub(rf"\b{re.escape(param)}\b", arg, expanded)
            extra.append(f"#define {target} {expanded}")
    return extra


def parse_ioctl_macros(text: str, *, defines: dict[str, str] | None = None,
                       sizes: dict[str, int] | None = None) -> list[IoctlSpec]:
    """Alle aufloesbaren ``#define NAME _IO*(...)`` als :class:`IoctlSpec` liefern.

    ``defines`` loest benannte Konstanten in ``type``/``nr`` auf; ``sizes`` ist
    die Typ->Byte-Tabelle (vom Struct-Parser) fuer die ``size``-Komponente.
    Nicht aufloesbare Makros (unbekannte Konstante im Typ/nr) werden ausgelassen.
    Funktionsartige Wrapper-Makros (``IOCTL(NUM)``) werden zuvor expandiert.
    """
    defines = defines or {}
    sizes = sizes or {}
    specs: list[IoctlSpec] = []
    seen: set[str] = set()
    extra = _expand_wrapper_macros(text)
    scan_text = text + "\n" + "\n".join(extra) if extra else text
    for m in _MACRO_RE.finditer(scan_text):
        name = m.group("name")
        if name in seen:
            continue
        type_magic = parse_int(m.group("type"), defines)
        nr = parse_int(m.group("nr"), defines)
        if type_magic is None or nr is None:
            continue
        direction = _DIRS[m.group("macro")]
        arg = m.group("arg")
        size = _resolve_size(arg, sizes)
        arg_type = None
        if arg:
            at = re.sub(r"sizeof\s*\(\s*([^)]+?)\s*\)", r"\1", arg).strip()
            arg_type = re.sub(r"^(struct|union|const)\s+", "", at).strip() or None
        seen.add(name)
        specs.append(IoctlSpec(
            name=name, type_magic=type_magic, nr=nr, size=size,
            direction=_DIR_NAME[direction],
            code=_ioc(direction, type_magic, nr, size), arg_type=arg_type,
        ))
    return specs


# -- Windows CTL_CODE -------------------------------------------------------
#
# Windows-ioctl-Kodierung (winioctl.h)::
#
#     code = (DeviceType << 16) | (Access << 14) | (Function << 2) | Method
#
# ``CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_NEITHER, FILE_ANY_ACCESS)``
# (das HEVD-Windows-Idiom) -> ``0x222003``; die Funktion in Schritten von 1
# entspricht Code-Schritten von 4 (``Function << 2``).

# Gaengige DDK-Konstanten, damit CTL_CODE-Makros ohne winioctl.h aufloesbar sind.
# Werte als Strings (wie gesammelte #defines), damit parse_int sie aufloest;
# Nutzer-``#define``s (z.B. ein eigener FILE_DEVICE-Wert) ueberschreiben diese.
_WIN_IOCTL_CONSTS = {
    "FILE_DEVICE_UNKNOWN": "0x22",
    "FILE_DEVICE_BEEP": "0x01",
    "METHOD_BUFFERED": "0",
    "METHOD_IN_DIRECT": "1",
    "METHOD_OUT_DIRECT": "2",
    "METHOD_NEITHER": "3",
    "FILE_ANY_ACCESS": "0",
    "FILE_READ_ACCESS": "1",
    "FILE_WRITE_ACCESS": "2",
}
_METHOD_NAME = {0: "buffered", 1: "in_direct", 2: "out_direct", 3: "neither"}

# Ein #define, das einen Namen einem CTL_CODE(...) zuordnet. Die vier Argumente
# koennen Literale, benannte Konstanten oder einfache A+B/A|B-Ausdruecke sein.
_CTL_CODE_RE = re.compile(
    r"#\s*define\s+(?P<name>\w+)\s+"
    r"CTL_CODE\s*\(\s*"
    r"(?P<dt>[^,]+?)\s*,\s*"
    r"(?P<fn>[^,]+?)\s*,\s*"
    r"(?P<method>[^,]+?)\s*,\s*"
    r"(?P<access>[^,)]+?)\s*\)"
)

# Funktionsartiges Wrapper-Makro um ein CTL_CODE, z.B.
#   #define HEVD_IOCTL(nr) CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800 + nr, \
#                                   METHOD_NEITHER, FILE_ANY_ACCESS)
_WIN_WRAPPER_DEF_RE = re.compile(
    r"#\s*define\s+(?P<wname>\w+)\s*\(\s*(?P<params>[\w\s,]*?)\s*\)\s+"
    r"(?P<body>CTL_CODE\s*\([^\n]*\))"
)


@dataclass
class CtlCodeSpec:
    """Ein aufgeloester Windows-CTL_CODE (ioctl-Request)."""

    name: str
    device_type: int
    function: int
    method: int  # 0..3 (BUFFERED/IN_DIRECT/OUT_DIRECT/NEITHER)
    access: int  # 0..3 (ANY/READ/WRITE)
    code: int

    @property
    def method_name(self) -> str:
        return _METHOD_NAME.get(self.method, str(self.method))


def ctl_code(device_type: int, function: int, method: int, access: int) -> int:
    """Windows-CTL_CODE kodieren (vgl. ``CTL_CODE`` in winioctl.h)."""
    return (((device_type & 0xFFFF) << 16) | ((access & 0x3) << 14)
            | ((function & 0xFFF) << 2) | (method & 0x3))


def decode_ctl_code(code: int, name: str | None = None) -> CtlCodeSpec:
    """Einen rohen 32-bit-CTL_CODE in seine Bestandteile zerlegen (Rueckweg)."""
    code &= 0xFFFFFFFF
    return CtlCodeSpec(
        name=name or f"ioctl_0x{code:08X}",
        device_type=(code >> 16) & 0xFFFF,
        access=(code >> 14) & 0x3,
        function=(code >> 2) & 0xFFF,
        method=code & 0x3,
        code=code,
    )


def parse_ctl_code_macros(text: str, *,
                          defines: dict[str, str] | None = None) -> list[CtlCodeSpec]:
    """Alle aufloesbaren ``#define NAME CTL_CODE(...)`` als :class:`CtlCodeSpec`.

    DDK-Standardkonstanten (``FILE_DEVICE_UNKNOWN``, ``METHOD_*``,
    ``FILE_*_ACCESS``) sind vorbelegt; ``defines`` (aus den Quellen gesammelt)
    ueberschreibt/ergaenzt sie. Funktionsartige Wrapper-Makros (das HEVD-Idiom
    ``HEVD_IOCTL(nr)``) werden zuvor expandiert. Nicht aufloesbare Makros
    (unbekannte Konstante) werden ausgelassen.
    """
    merged = dict(_WIN_IOCTL_CONSTS)
    if defines:
        merged.update(defines)
    specs: list[CtlCodeSpec] = []
    seen: set[str] = set()
    extra = _expand_wrapper_macros(text, _WIN_WRAPPER_DEF_RE)
    scan_text = text + "\n" + "\n".join(extra) if extra else text
    for m in _CTL_CODE_RE.finditer(_strip_comments(scan_text)):
        name = m.group("name")
        if name in seen:
            continue
        dt = parse_int(m.group("dt"), merged)
        fn = parse_int(m.group("fn"), merged)
        method = parse_int(m.group("method"), merged)
        access = parse_int(m.group("access"), merged)
        if dt is None or fn is None or method is None or access is None:
            continue
        seen.add(name)
        specs.append(CtlCodeSpec(
            name=name, device_type=dt, function=fn, method=method, access=access,
            code=ctl_code(dt, fn, method, access),
        ))
    return specs
