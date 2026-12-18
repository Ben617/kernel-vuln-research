# Feldbewusste Mutation (Eingabe-Layout)

Reines Byte-Fuzzing scheitert oft an Validierungen: Laengenfelder muessen zur
Puffergroesse passen, Integer-Felder an festen Offsets wollen sinnvolle
Grenzwerte, und Adress-/Wert-Felder liegen an bestimmten Stellen. Mit einem
**Eingabe-Layout** (`fuzzing.structure`) zerlegt der Mutator die Eingabe in
typisierte Felder und mutiert gezielt einzelne davon.

Ohne `structure` (Default) bleibt alles bei der generischen Byte-Mutation.

## Feldtypen

| `type` | Bedeutung |
|--------|-----------|
| `u8`/`u16`/`u32`/`u64` | Integer-Feld fester Breite (little-endian). Bekommt interessante Grenzwerte, Dictionary-Tokens oder Zufall. |
| `len` | Integer-Feld (Breite `width`, Default 4), dessen Wert die Laenge des `bytes`-Feldes `of` abbildet. Wird konsistent gehalten — ausser es ist selbst das Mutationsziel (dann Grenzwert -> Laengen-/Puffer-Desync). |
| `bytes` | Blob. Mit `size` fest; ohne `size` **variabel** (genau ein solches Feld je Layout). Das variable Feld ist der Wachstums-/Ueberlauf-Treiber. |

Felder mit `name` lassen sich von `len.of` referenzieren.

## Wie der Mutator ein Layout nutzt

1. Eingabe nach dem Layout in Felder zerlegen (zu kurze Felder werden mit Null
   aufgefuellt; das variable Feld nimmt den Rest).
2. Ein Feld zufaellig waehlen und typgerecht mutieren:
   - Integer/len: Grenzwert, Dictionary-Token oder Zufall.
   - bytes: wachsen (bis `max_input_size`), schrumpfen oder Byte kippen.
3. `len`-Felder konsistent zur Laenge ihres `of`-Feldes setzen (ausser das
   gewaehlte Ziel war selbst ein `len`-Feld).
4. Serialisieren, auf `max_input_size` begrenzen.

Zu ~80 % wird feldbewusst mutiert, zu ~20 % generisch (Robustheit, falls das
Layout die reale Struktur nicht exakt trifft).

## Beispiele

**{Laenge, Daten}-Puffer** (klassisch fuer Laengen-/Overflow-Bugs):

```yaml
fuzzing:
  structure:
    - {type: len, name: n, of: body, width: 4}
    - {type: bytes, name: body}
```

**HEVD Arbitrary-Write** – der Eingabepuffer ist ein `{What, Where}`-Paar aus
zwei 64-bit-Werten:

```yaml
fuzzing:
  structure:
    - {type: u64, name: what}
    - {type: u64, name: where}
```

Hier setzt der Mutator Grenzwerte in `what`/`where` an genau den richtigen
Offsets — was mit blindem Byte-Fuzzing kaum zu treffen ist.

## Grenzen

- Das Layout gilt **global** fuer den Lauf, nicht pro ioctl-Code. Fuer Ziele mit
  je ioctl unterschiedlichen Strukturen (z.B. HEVD Stack-Overflow = Rohpuffer
  vs. Arbitrary-Write = `{u64,u64}`) laeuft man am besten getrennte Laeufe mit
  passender `structure` (oder gar keiner fuer den Rohpuffer-Fall).
- Pointer-/Handle-Felder mit *gueltigen* Kernel-Adressen kann das Layout nicht
  erraten; es liefert nur sinnvolle Grenzwerte. Eine echte Grammatik (verkettete
  Objekte, abhaengige Felder) waere der naechste Ausbau.
