# HEVD-Linux als Stufe-B-Referenzziel

HEVD (HackSys Extreme Vulnerable Driver) ist ein real existierender, offen
dokumentierter Uebungstreiber mit bekannten Bugklassen. Der Linux-Port eignet
sich als erstes **echtes** Stufe-B-Ziel (siehe [stufe-b-plan.md](stufe-b-plan.md)),
nachdem [Stufe A](stufe-a-setup.md) gegen `kvr_vuln` laeuft.

> ⚠️ Nur in einer isolierten KASAN/KCOV-VM. HEVD ist absichtlich verwundbar.

## Was an HEVD-Linux anders ist

Anders als `kvr_vuln` nimmt HEVD als ioctl-Argument **keinen** direkten Puffer,
sondern einen **Zeiger auf ein Deskriptor-Struct**:

```c
struct hevd_io {
    void   *input_buffer;
    size_t  input_buffer_length;
    void   *output_buffer;
    size_t  output_buffer_length;
};
```

Der Treiber liest also einen User-Pointer aus dem Argument und dereferenziert
ihn. Fuettert man ihn mit rohen Fuzz-Bytes (Modus `inline`), landet in
`input_buffer` ein ungueltiger Pointer -> `copy_from_user` scheitert ->
`-EFAULT`, **kein Bug**. Deshalb gibt es in `kvr` den Modus **`ioctl_arg:
indirect`**: kvr legt die Fuzz-Bytes in einen eigenen User-Puffer und uebergibt
ein nach `ioctl_struct` gepacktes Deskriptor-Struct (Zeiger + Laenge). Die
Laenge `in_len` ist die Payload-Laenge — waechst sie ueber `BUFFER_SIZE` (512),
laeuft der Stack-Puffer ueber.

## Erreichbare ioctl-Codes

Die Linux-`.c` dispatcht nur vier Codes (`_IOWR('h', NR, struct hevd_io)`,
`sizeof(struct hevd_io)=32` auf 64-bit):

| Code (64-bit) | NR | Bugklasse |
|---------------|----|-----------|
| `0xC0206800` | 0 | Buffer Overflow (Stack) |
| `0xC0206802` | 2 | Arbitrary Write |
| `0xC0206809` | 9 | Integer Overflow |
| `0xC020680B` | 0xB | Uninitialized Memory (Stack) |

> Hinweis: Die Codes gelten fuer 64-bit-Userspace (sizeof=32). Unter 32-bit ist
> `sizeof(struct hevd_io)=16` und die Codes lauten `0xC0106800 | NR`.

## Schritte

1. **KASAN-Kernel** mit `CONFIG_KASAN_STACK=y` und `CONFIG_KCOV=y` im Gast
   (das Fragment [kasan-kcov.config](../virtualisation/scripts/kasan-kcov.config)
   hat beides). Ohne `KASAN_STACK` wird der Stack-Overflow nur ueber den
   Stack-Canary (Panic) sichtbar, nicht als sauberer KASAN-Report.
2. **Treiber einrichten** im Gast:
   [setup-hevd-linux.sh](../virtualisation/scripts/setup-hevd-linux.sh) klont,
   baut und laedt den Linux-Port und legt `/dev/HackSysExtremeVulnerableDriver`
   an.
3. **Config** uebernehmen:

   ```bash
   cp config/config.hevd-linux.example.yaml config/config.yaml
   ```

4. **Starten** — lokal im Gast (root fuer KCOV/kmsg):

   ```bash
   sudo .venv/bin/kvr fuzz --os linux --coverage
   ```

   oder ueber den Orchestrator vom Host:

   ```bash
   python -m virtualisation.main --os linux \
     --image <vm> --ssh-key <key> \
     --kernel-deb kernel-out/linux-image-*-kasan_*.deb \
     --kernel-deb kernel-out/linux-headers-*-kasan_*.deb \
     --driver-setup virtualisation/scripts/setup-hevd-linux.sh \
     --restore-rounds 50
   ```

   Wichtig: **beide** `.deb` (Image **und** Header) uebergeben – der HEVD-Build im
   Gast baut gegen den KASAN-Kernel und braucht dessen Header. Das Setup-Skript
   bricht sonst mit einem Hinweis ab.

5. **Auswerten**:

   ```bash
   .venv/bin/kvr triage --min-severity low
   .venv/bin/kvr report --crash vm-results/crashes/<id>.json
   ```

## Erwartetes Ergebnis

Das erste Ziel ist der **Stack-Buffer-Overflow** (`0xC0206800`): sobald der
Fuzzer eine Eingabe > 512 Byte erzeugt, sollte KASAN einen
`stack-out-of-bounds`-Report (bzw. bei nur Canary eine `Kernel panic -
stack-protector`-Meldung) liefern. Bleibt das aus, zuerst pruefen:

- Laeuft wirklich ein KASAN-Kernel mit `KASAN_STACK`? (`dmesg | grep -i kasan`.)
- Ist `/dev/HackSysExtremeVulnerableDriver` da? Stimmt `device` in der Config?
- Ist `max_input_size` > 512, damit `in_len` ueberhaupt ueberlaufen kann?

## Grenzen / naechste Schritte

- Arbitrary-Write (`0xC0206802`) braucht ueber die reine Laenge hinaus
  **strukturierte** Eingaben (gueltige Ziel-Adresse/Wert) — ein Kandidat fuer
  den grammatik-/feldbewussten Mutator aus Saeule 2 des Stufe-B-Plans.
- Der indirekte Modus nimmt 64-bit-Pointer/`size_t` an (`<Q`). Fuer 32-bit-Gaeste
  muessten Feldbreite und ioctl-Codes angepasst werden.
