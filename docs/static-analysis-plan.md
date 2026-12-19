# Statische Ziel-Analyse — Plan (Recon-Modul)

> ⚠️ Nur gegen autorisierte Ziele. Statische Analyse liest Quellen/Binaries,
> fuehrt nichts aus — aber die daraus abgeleitete Angriffsflaeche wird gefuzzt,
> und das gehoert in eine isolierte KASAN/KCOV-VM (s. [stufe-b-plan.md](stufe-b-plan.md)).

## Warum

Der Fuzzer ruft nur, was man ihm nennt: Geraete-Knoten, ioctl-Codes, Struct-
Layout, Magic-Werte (Saeule 1 in [stufe-b-plan.md](stufe-b-plan.md)). Heute ist
das **Handarbeit pro Ziel** — fuer HEVD haben wir die ioctl-Codes, das
`hevd_io`-Struct und den Device-Namen aus den Quellen herausgelesen und
`config.yaml` + Dictionary von Hand gefuellt (s. [hevd-linux.md](hevd-linux.md)).

Genau diese Recherche laesst sich zu grossen Teilen **statisch automatisieren**.
Statische Analyse und Fuzzing ergaenzen sich:

- **Statisch** kartiert die Angriffsflaeche (welche Einsprungpunkte gibt es,
  welche Groessen/Konstanten erwarten sie) und liefert **Seeds** — ohne das Ziel
  auszufuehren.
- **Dynamisch** (kvr) graebt mit Coverage-Feedback nach echten Bugs.

Das Recon-Modul kuerzt also die Vorlaufzeit pro neuem Ziel drastisch und macht
die heute implizite Saeule-1-Arbeit reproduzierbar und pruefbar.

## Ziel: was extrahiert wird

Ausgabe ist ein **Config-Fragment** (direkt in `config/config.yaml` einsetzbar)
plus ein **Dictionary** und optional **Seed-Korpus-Eintraege**:

| Artefakt | Fuettert | Beispiel (HEVD) |
|----------|----------|-----------------|
| Device-Knoten | `target.linux.device` | `/dev/HackSysExtremeVulnerableDriver` |
| ioctl-Codes | `target.linux.ioctl_requests` | `0xC0206800, 0xC0206802, …` |
| Struct-Layout | `target.linux.ioctl_struct` (indirekter Modus) | Zeiger + Laenge, `sizeof 32` |
| Magic-Werte/Groessen | Dictionary `dicts/<ziel>.txt` | `BUFFER_SIZE=512`, `_IO`-Typ 'h' |
| Gueltige Aufrufe | Seed-Korpus `corpus/` | ein legitimes `hevd_io` je Handler |

## Zwei Quellen, zwei Extraktoren

### A. Aus Treiber-**Quellen** (Headern/`.c`) — MVP, hoher ROI

Viele Ziele (HEVD, viele Out-of-tree-Module, Bug-Bounty-Targets mit offenem
Code) liefern Quellen. Dann reicht gezieltes Parsen:

- **ioctl-Codes**: `_IO`, `_IOR`, `_IOW`, `_IOWR`-Makros einsammeln und
  auswerten (Typ-Magic, NR, `sizeof`-Argument -> Richtung + Groesse -> roher
  32-bit-Code). Erst per Regex (schnell, abhaengigkeitsarm), spaeter optional
  ueber `pycparser`/libclang fuer Makro-Aufloesung.
- **Device-Knoten**: `misc_register`/`.name =`, `device_create`, `cdev`-Namen
  aus den Quellen ziehen.
- **Struct-Layout**: die als ioctl-Argument benutzte `struct`-Definition
  einlesen -> Feldreihenfolge/-groessen -> `ioctl_struct` (Zeiger-/Laengenfelder
  markieren, passend zum feld-bewussten Mutator, s. [structured-input.md](structured-input.md)).
- **Magic/Groessen**: `#define`-Konstanten (`BUFFER_SIZE`, Magic-Zahlen) ->
  Dictionary.

### B. Aus kompiliertem **`.ko`/Binary** — Ausbaustufe

Ohne Quellen (nur Modul vorhanden):

- **Symbole/Strings**: `nm`/`objdump`/`readelf`, Geraete-Name oft als String,
  Handler-Symbole (`*_ioctl`) als Einsprungpunkte.
- **ioctl-Codes**: Disassembly der `*_ioctl`-Funktion, `cmp`/`switch` auf den
  cmd-Parameter -> dispatchte Codes. Beginnen mit `objdump -d` + Muster; spaeter
  optional Capstone/angr fuer robustes Switch-Recovery.
- **Reachability** (spaeter): welche Handler welche `copy_from_user`-Groessen
  erwarten -> Laengen-Hinweise fuers Dictionary.

A liefert am meisten mit dem geringsten Aufwand und wird zuerst gebaut; B ist
der Ausbau fuer Closed-Source-Ziele.

## CLI / Modul

```
kvr recon --source <pfad-zu-quellen>   # Extraktor A
kvr recon --module <pfad-zu-.ko>       # Extraktor B
# -> schreibt config-fragment (stdout oder --out), dict, optional seeds
```

Modul-Layout (reine, testbare Funktionen; Analyse getrennt von I/O):

```
src/kvr/recon/
  __init__.py
  ioctl.py       # _IO*-Makros parsen -> IoctlSpec(code, dir, size, nr)
  structs.py     # C-struct -> FieldSpec-Liste (passt zu fuzzing/structure.py)
  source.py      # Extraktor A (Quellen -> Specs) + Heuristik-Lauf
  binary.py      # Extraktor B (.ko -> Specs), via objdump
  heuristics.py  # Phase 4: auffaellige Muster -> Priorisierungs-Zeiger
  emit.py        # Specs -> config-Fragment (yaml) + dict + findings-Report
```

`IoctlSpec`/`FieldSpec` sind reine Datenklassen und direkt unit-testbar
(Eingabe-Text -> erwartete Specs), ganz ohne echtes Ziel.

## Phasen

1. ~~**MVP (Extraktor A, Quellen, nur Regex)**~~ — **erledigt**. `_IO*`-Makros +
   `#define`s + Device-Name -> Config-Fragment + Dictionary. Gegen HEVD
   validiert (Test `test_recon.py`): die bekannten Codes (`0xC0206800`,
   `0xC0206802`), `size 32` und `/dev/HackSys…` werden selbst hergeleitet.
   Umgesetzt in `src/kvr/recon/` (`ioctl.py`, `source.py`, `emit.py`), CLI
   `kvr recon SRC... [--out] [--dict]`.
2. ~~**Struct-Inferenz**~~ — **erledigt**. Die ioctl-Argument-`struct` wird
   geparst (`cstruct.py`): ein Zeiger-Deskriptor -> `ioctl_struct`
   (`[in_ptr,in_len,out_ptr,out_len]`, indirekter Modus); ein flaches
   Eingabe-Struct -> `fuzzing.structure`-Layout fuer den feld-bewussten Mutator
   (`len`/`bytes`-Felder, `of`-Bezug). Round-Trip gegen die echte Config/den
   echten Dictionary-Parser getestet.
3. ~~**Extraktor B (Binary)**~~ — **erledigt**. Fuer Closed-Source-Ziele:
   Geraete-Knoten aus den Strings (`/dev/...`, reine Python-`strings`), ioctl-Codes
   aus dem Disassembly (`objdump -d`, Immediates aus `cmp`/`sub` -> `_IOC`-Plausibilitaet
   per `looks_like_ioctl_code` -> `decode_ioctl_code`). Umgesetzt in
   `src/kvr/recon/binary.py`, CLI `kvr recon --module <.ko>`. `objdump` ist eine
   duenne, injizierbare IO-Schicht; die Auswertung ist rein getestet
   (`test_recon_binary.py`). Nur lesend – das Modul wird nie geladen.
4. ~~**Heuristik-Kandidaten**~~ — **erledigt**. `scan_heuristics` (in
   `src/kvr/recon/heuristics.py`) markiert auffaellige Muster
   (`copy_from_user`, ungebundene `memcpy`/`strcpy`, `get_user`,
   nutzergesteuerte `kmalloc`-Groesse, feste Puffergroessen) als
   Priorisierungs-**Zeiger** – nie als Bug-Beweis. Feste Puffergroessen fliessen
   zusaetzlich ins Dictionary (`emit_dict`), der Report kommt ueber
   `emit_findings`. Quellenbasiert, in `recon_text` eingehaengt
   (`test_recon_heuristics.py`).

Jede Phase ist ein eigener Branch. **Alle vier Phasen sind umgesetzt** – 1/2
quellenbasiert (Codes/Structs/Device), 3 fuer Closed-Source (`.ko`), 4 als
Heuristik-Zeiger fuer die Fuzzer-Priorisierung.

## Abgrenzung / Grenzen

- **Kein Ausfuehren**: der Extraktor liest nur (Text bzw. `objdump`-Ausgabe).
  Ein fremdes `.ko`/Quellen in ein eigenes, leeres Verzeichnis legen und als
  Argument uebergeben — nicht aus dessen Verzeichnis heraus Tools starten.
- **Statik irrt**: Makro-Aufloesung, bedingte Kompilierung und indirekte
  Dispatches koennen Codes verfehlen oder zu viel melden. Das Ergebnis ist ein
  **Vorschlag**, den man vor dem Fuzzing sichtet — nicht die Wahrheit.
- **Autorisierung** bleibt Pflicht und wandert unveraendert in `engagement`.

## Bezug zum Rest

- Fuettert Saeule 1 (Zieldefinition) und Saeule 2 (Seed-Korpus) aus
  [stufe-b-plan.md](stufe-b-plan.md).
- Struct-Ausgabe passt zum indirekten ioctl-Modus und zum feld-bewussten
  Mutator ([structured-input.md](structured-input.md)).
- HEVD ([hevd-linux.md](hevd-linux.md)) ist das Validierungsziel: der Extraktor
  muss die dort heute handgepflegten Werte selbst herleiten.
