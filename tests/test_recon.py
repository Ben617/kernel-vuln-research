"""Tests fuer die statische Ziel-Analyse (kvr.recon).

Reine Textanalyse -> gut testbar ohne echtes Ziel. HEVD-Linux ist das
Referenzziel: der Extraktor muss die heute handgepflegten Werte (ioctl-Codes,
Deskriptor-Struct, Device) selbst herleiten. Zusaetzlich Round-Trips: das
emittierte Config-Fragment muss in die echte Config laden, das Dictionary in
den echten Dictionary-Parser.
"""

from __future__ import annotations

import yaml

from kvr.config import Config
from kvr.fuzzing.dictionary import Dictionary
from kvr.recon.cstruct import (
    descriptor_struct,
    parse_struct,
    struct_sizes,
    to_field_specs,
)
from kvr.recon.emit import emit_config_fragment, emit_dict
from kvr.recon.ioctl import (
    ctl_code,
    decode_ctl_code,
    parse_ctl_code_macros,
    parse_int,
    parse_ioctl_macros,
)
from kvr.recon.source import recon_sources, recon_text

# Repraesentativer HEVD-Linux-Ausschnitt (ioctl-Makros + Deskriptor-Struct).
HEVD = """
#define HACKSYS_DEVICE_NAME "HackSysExtremeVulnerableDriver"

typedef struct _HEVD_IO {
    void *InputBuffer;
    size_t InputBufferLength;
    void *OutputBuffer;
    size_t OutputBufferLength;
} HEVD_IO;

#define HEVD_BUFFER_SIZE 512
#define HEVD_IOCTL_BUFFER_OVERFLOW_STACK  _IOWR('h', 0, HEVD_IO)
#define HEVD_IOCTL_ARBITRARY_WRITE        _IOWR('h', 2, HEVD_IO)
"""


# -- ioctl-Kodierung -------------------------------------------------------
def test_parse_int_forms():
    assert parse_int("'h'") == 0x68
    assert parse_int("0x20") == 32
    assert parse_int("512") == 512
    assert parse_int("0x800 + 2") == 0x802
    assert parse_int("BASE | 1", {"BASE": "0x10"}) == 0x11
    assert parse_int("NOPE") is None


def test_ioctl_encoding_matches_hevd():
    specs = parse_ioctl_macros(HEVD, sizes={"HEVD_IO": 32})
    by_name = {s.name: s for s in specs}
    assert by_name["HEVD_IOCTL_BUFFER_OVERFLOW_STACK"].code == 0xC0206800
    assert by_name["HEVD_IOCTL_ARBITRARY_WRITE"].code == 0xC0206802
    stack = by_name["HEVD_IOCTL_BUFFER_OVERFLOW_STACK"]
    assert stack.type_magic == 0x68 and stack.nr == 0 and stack.size == 32
    assert stack.direction == "rw" and stack.arg_type == "HEVD_IO"


def test_ioctl_size_zero_when_type_unknown():
    # Ohne sizes-Tabelle bleibt die Groesse 0 (Typ nicht aufloesbar).
    specs = parse_ioctl_macros("#define X _IOWR('h', 0, HEVD_IO)")
    assert specs[0].size == 0


# -- C-Structs -------------------------------------------------------------
def test_struct_sizes_includes_typedef_alias():
    sizes = struct_sizes(HEVD)
    assert sizes.get("HEVD_IO") == 32
    assert sizes.get("_HEVD_IO") == 32


def test_descriptor_struct_maps_hevd_fields():
    fields = parse_struct(HEVD, "HEVD_IO")
    assert descriptor_struct(fields) == ["in_ptr", "in_len", "out_ptr", "out_len"]


def test_descriptor_empty_without_pointers():
    fields = parse_struct("struct r { unsigned int length; char data[16]; };", "r")
    # Kein Zeiger -> kein Deskriptor (kvr bleibt im inline-Modus).
    assert descriptor_struct(fields) == []


def test_to_field_specs_len_and_buffer():
    fields = parse_struct("struct r { unsigned int length; char payload[256]; };", "r")
    specs = to_field_specs(fields)
    assert specs[0] == {"type": "len", "name": "length", "width": 4, "of": "payload"}
    # Abschliessendes char-Array -> variables bytes-Feld (Ueberlauf-Treiber).
    assert specs[1] == {"type": "bytes", "name": "payload"}


# -- Ende-zu-Ende ----------------------------------------------------------
def test_recon_text_hevd_indirect():
    r = recon_text(HEVD)
    assert r.device == "/dev/HackSysExtremeVulnerableDriver"
    assert 0xC0206800 in r.codes and 0xC0206802 in r.codes
    assert r.descriptor == ["in_ptr", "in_len", "out_ptr", "out_len"]
    # Zeiger-Deskriptor -> indirekter Modus, kein Mutator-Layout.
    assert r.field_specs == []
    assert any("indirect" in n for n in r.notes)


def test_recon_text_flat_struct_yields_mutator_layout():
    src = (
        '#define DEV "/dev/myreq"\n'
        "struct req { unsigned int length; char payload[256]; };\n"
        "#define REQ_IOCTL _IOW('k', 1, struct req)\n"
    )
    r = recon_text(src)
    assert r.device == "/dev/myreq"
    assert r.descriptor == []  # kein Zeiger -> inline
    assert r.field_specs[0]["type"] == "len"
    assert any("structure" in n for n in r.notes)


def test_recon_sources_reads_directory(tmp_path):
    (tmp_path / "drv.h").write_text(HEVD, encoding="utf-8")
    r = recon_sources([tmp_path])
    assert 0xC0206800 in r.codes


# -- Round-Trips (echte Config / echtes Dictionary) ------------------------
def test_emitted_fragment_loads_into_config():
    fragment = emit_config_fragment(recon_text(HEVD))
    cfg = Config.model_validate(yaml.safe_load(fragment))
    lin = cfg.target.linux
    assert lin.interface == "ioctl"
    assert lin.device == "/dev/HackSysExtremeVulnerableDriver"
    assert lin.ioctl_arg == "indirect"
    assert lin.ioctl_struct == ["in_ptr", "in_len", "out_ptr", "out_len"]
    assert 0xC0206800 in lin.ioctl_requests


def test_emitted_flat_fragment_has_valid_structure():
    src = (
        "struct req { unsigned int length; char payload[256]; };\n"
        "#define REQ_IOCTL _IOW('k', 1, struct req)\n"
    )
    fragment = emit_config_fragment(recon_text(src))
    cfg = Config.model_validate(yaml.safe_load(fragment))
    # Das abgeleitete Layout muss die Mutator-Validierung bestehen.
    assert cfg.fuzzing.structure
    assert cfg.fuzzing.structure[0].type == "len"


def test_emitted_dict_parses(tmp_path):
    path = tmp_path / "hevd.txt"
    path.write_text(emit_dict(recon_text(HEVD)), encoding="utf-8")
    d = Dictionary.from_file(path)
    # ioctl-Code als 4-Byte-LE-Token enthalten.
    assert (0xC0206800).to_bytes(4, "little") in d.tokens


def test_wrapper_macro_resolution_hevd_idiom():
    """Echtes HEVD-Idiom: Codes via funktionsartigem Wrapper-Makro IOCTL(NUM)."""
    src = (
        "#define IOCTL(NUM) _IOWR('h', NUM, struct hevd_io)\n"
        "#define HEVD_IOCTL_BUFFER_OVERFLOW_STACK  IOCTL(0)\n"
        "#define HEVD_IOCTL_ARBITRARY_WRITE        IOCTL(2)\n"
        "#define HEVD_IOCTL_INTEGER_OVERFLOW       IOCTL(9)\n"
        "//#define HEVD_IOCTL_INSECURE_FILE        IOCTL(0x80E)\n"
    )
    codes = {s.name: s.code for s in parse_ioctl_macros(src, sizes={"hevd_io": 32})}
    assert codes["HEVD_IOCTL_BUFFER_OVERFLOW_STACK"] == 0xC0206800
    assert codes["HEVD_IOCTL_ARBITRARY_WRITE"] == 0xC0206802
    assert codes["HEVD_IOCTL_INTEGER_OVERFLOW"] == 0xC0206809
    # Auskommentierte Verwendung wird ignoriert; das Wrapper-Makro ist kein Code.
    assert "HEVD_IOCTL_INSECURE_FILE" not in codes
    assert "IOCTL" not in codes


def test_wrapper_macro_arg_type_descriptor():
    """Der Argumenttyp aus dem Wrapper (struct hevd_io) bleibt erhalten."""
    specs = parse_ioctl_macros(
        "#define IOCTL(NUM) _IOWR('h', NUM, struct hevd_io)\n"
        "#define HEVD_X IOCTL(1)\n",
        sizes={"hevd_io": 32},
    )
    assert specs[0].arg_type == "hevd_io" and specs[0].size == 32


# -- Windows CTL_CODE (W3) --------------------------------------------------

# Repraesentativer HEVD-Windows-Ausschnitt: direkte CTL_CODE-#defines, das
# funktionsartige Wrapper-Idiom und der Geraete-Symlink.
HEVD_WIN = r"""
#define FILE_DEVICE_UNKNOWN 0x00000022
#define METHOD_NEITHER 3
#define FILE_ANY_ACCESS 0

#define HEVD_IOCTL_BUFFER_OVERFLOW_STACK  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_NEITHER, FILE_ANY_ACCESS)
#define HEVD_IOCTL(nr)                    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800 + nr, METHOD_NEITHER, FILE_ANY_ACCESS)
#define HEVD_IOCTL_ARBITRARY_WRITE        HEVD_IOCTL(2)

NTSTATUS DriverEntry() {
    RtlInitUnicodeString(&DosDeviceName, L"\\DosDevices\\HackSysExtremeVulnerableDriver");
}
"""


def test_ctl_code_encoding_and_decode_roundtrip():
    # CTL_CODE(0x22, 0x800, METHOD_NEITHER=3, FILE_ANY_ACCESS=0) -> 0x222003
    assert ctl_code(0x22, 0x800, 3, 0) == 0x222003
    assert ctl_code(0x22, 0x801, 3, 0) == 0x222007  # Function +1 -> Code +4
    spec = decode_ctl_code(0x222003)
    assert (spec.device_type, spec.function, spec.method, spec.access) == (0x22, 0x800, 3, 0)
    assert spec.method_name == "neither"


def test_parse_ctl_code_direct_and_wrapper():
    by = {s.name: s for s in parse_ctl_code_macros(HEVD_WIN)}
    assert by["HEVD_IOCTL_BUFFER_OVERFLOW_STACK"].code == 0x222003
    # Wrapper HEVD_IOCTL(2) -> Function 0x802 -> 0x22200B.
    assert by["HEVD_IOCTL_ARBITRARY_WRITE"].code == 0x22200B
    # Das Wrapper-Makro selbst ist kein Request-Code.
    assert "HEVD_IOCTL" not in by


def test_parse_ctl_code_uses_builtin_ddk_constants():
    # Ohne eigene #defines: die DDK-Standardkonstanten sind vorbelegt.
    specs = parse_ctl_code_macros(
        "#define IOCTL_X CTL_CODE(FILE_DEVICE_UNKNOWN, 0x900, METHOD_BUFFERED, FILE_ANY_ACCESS)"
    )
    assert specs[0].code == ctl_code(0x22, 0x900, 0, 0)
    assert specs[0].method_name == "buffered"


def test_recon_text_detects_windows_and_symlink():
    r = recon_text(HEVD_WIN)
    assert r.os == "windows"
    assert r.driver_symlink == r"\\.\HackSysExtremeVulnerableDriver"
    assert r.codes == [0x222003, 0x22200B]


def test_emit_windows_fragment_matches_config_shape():
    frag = emit_config_fragment(recon_text(HEVD_WIN))
    assert "os: windows" in frag
    assert r'driver_symlink: "\\\\.\\HackSysExtremeVulnerableDriver"' in frag
    assert "ioctl_codes:" in frag
    assert "0x222003" in frag and "0x22200B" in frag


def test_linux_recon_still_linux():
    # Regression: der Linux-Pfad bleibt unberuehrt (kein CTL_CODE -> os=linux).
    r = recon_text(HEVD)
    assert r.os == "linux"
    assert "os: linux" in emit_config_fragment(r)
