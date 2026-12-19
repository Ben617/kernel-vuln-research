# HEVD-Linux Seed-Korpus

Von Hand gebaute Start-Eingaben fuer HEVD-Linux (Saeule 2 in
[../../docs/stufe-b-plan.md](../../docs/stufe-b-plan.md)). Sie geben dem Fuzzer
pro Handler einen gueltigen Einstieg, den der Mutator weitertreibt – statt bei
Null zu beginnen. Geladen ueber `fuzzing.seed_dir: "seeds/hevd"` (s.
[../../config/config.hevd-linux.example.yaml](../../config/config.hevd-linux.example.yaml)).

Anders als der Laufzeit-`corpus/` (gitignored, nicht in die VM kopiert) ist
`seeds/` versioniert und wird ins Tarball gepackt, landet also im Gast und wird
dort beim Start in den Korpus uebernommen.

## Eingabeformat (indirekter ioctl-Modus)

HEVD laeuft mit `ioctl_arg: indirect` und
`ioctl_requests: [0xC0206800, 0xC0206802, 0xC0206809, 0xC020680B]`.

* **Byte 0 waehlt den Code**: `ioctl_requests[byte0 % 4]`.
* Der **ganze** Puffer (Byte 0 eingeschlossen) wird an `in_ptr` gelegt,
  `in_len = len(puffer)` (s. `src/kvr/targets/linux.py::_do_ioctl_indirect`).

## Seeds

| Datei | Byte0 | index | Code | Bytes | Zweck |
|-------|-------|-------|------|-------|-------|
| `stack_small.bin` | 0x00 | 0 | 0xC0206800 | 65 | Stack-Overflow: gueltig < BUFFER_SIZE (512) |
| `stack_boundary.bin` | 0x00 | 0 | 0xC0206800 | 512 | nahe 512 – Mutator erreicht schnell > 512 |
| `arbitrary_write.bin` | 0x41 | 1 | 0xC0206802 | 16 | Arbitrary-Write: `{What(8), Where(8)}` |
| `integer_overflow.bin` | 0xFE | 2 | 0xC0206809 | 24 | Integer-Overflow: grosser Groessenwert + Daten |
| `uninit_stack.bin` | 0x03 | 3 | 0xC020680B | 8 | Uninit-Memory-Stack: kleiner Puffer |

Die Struktur wird von `tests/test_seeds_hevd.py` geprueft (Selektor-Byte ->
erwarteter Handler, plausible Groessen). Zum Neu-Erzeugen siehe die
Seed-Definitionen in diesem README bzw. den Commit, der sie angelegt hat.
