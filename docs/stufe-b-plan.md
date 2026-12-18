# Stufe B: Fuzzing gegen echten Linux-Kernel-Code — Plan & Vorbereitung

Stufe A (siehe [stufe-a-setup.md](stufe-a-setup.md)) laeuft gegen den
Uebungstreiber `kvr_vuln`, dessen Angriffsflaeche bekannt ist. Stufe B heisst:
`kvr` gegen **echten** Kernel-Code richten (ein realer Treiber, ein Subsystem,
ein Bug-Bounty-Ziel). Das ist kein Schalter, sondern Arbeit **pro Ziel** plus
ein paar Framework-Erweiterungen.

Dieses Dokument buendelt, was dafuer vorbereitet ist und was noch zu tun ist.

> ⚠️ Nur in isolierter KASAN/KCOV-VM und nur gegen autorisierte Ziele. Der
> `engagement`-Scope landet in jedem Report.

---

## Was bereits vorbereitet ist

| Baustein | Status | Wo |
|----------|--------|-----|
| Ziel-Config (Vorlage, annotiert) | **bereit** | [config/config.linux-real-target.example.yaml](../config/config.linux-real-target.example.yaml) |
| Dictionary-Vorlage + Format | **bereit** | [dicts/example-ioctl.txt](../dicts/example-ioctl.txt) |
| ioctl/syscall/procfs-Interfaces | **im Code vorhanden** | `src/kvr/targets/linux.py` |
| KCOV-Coverage-Feedback | **im Code vorhanden** | `src/kvr/targets/_kcov.py` |
| KASAN-Crash-Erkennung via /dev/kmsg | **im Code vorhanden** | `src/kvr/targets/linux.py` |
| Triage/Bewertung/Report | **im Code vorhanden** | `src/kvr/triage/` |
| VM-Orchestrierung + Restore-Schleife | **im Code vorhanden** | `virtualisation/` |
| Indirekter ioctl-Modus (Zeiger + Laenge) | **im Code vorhanden** | `src/kvr/targets/linux.py` (`ioctl_arg: indirect`) |
| HEVD-Linux als Referenzziel | **eingerichtet** | [hevd-linux.md](hevd-linux.md) |

Das Geruest steht also. Die eigentliche Stufe-B-Arbeit teilt sich in **drei
Saeulen**.

---

## Saeule 1 — Zieldefinition (pro Ziel, kein Code)

Der Fuzzer ruft nur, was du ihm nennst. Fuer jedes neue Ziel:

- [ ] Autorisierung klaeren und unter `engagement` dokumentieren.
- [ ] Angriffsflaeche recherchieren: Welcher Geraete-Knoten? Welche
      ioctl-Codes? (Aus Treiber-Quellen, Headern, oder Reverse-Engineering.)
- [ ] `config/config.yaml` aus der Vorlage ableiten, `device` und
      `ioctl_requests` (bzw. `allowed_syscalls`) fuellen.
- [ ] Ziel-Dictionary unter `dicts/<ziel>.txt` anlegen (Magic-Werte, Groessen,
      Typ-Felder) und `dict_path` setzen.

**Referenzziel eingerichtet:** HEVD-Linux (HackSys Extreme Vulnerable Driver)
steht als erstes echtes Ziel bereit — Setup-Skript, Config, Dictionary und
Runbook: [hevd-linux.md](hevd-linux.md). Es diente zugleich als erster Nutzer
des indirekten ioctl-Modus (siehe Saeule 2).

## Saeule 2 — Struktur-bewusste Eingaben (Framework-Erweiterung)

Echte ioctls erwarten gueltige Structs; reines Byte-Fuzzing scheitert an
Laengen-Checks, Magic-Werten und `copy_from_user`-Groessen.

- [x] **Indirekter ioctl-Modus** (`ioctl_arg: indirect`): kvr legt die Fuzz-
      Bytes in einen eigenen User-Puffer und uebergibt ein Deskriptor-Struct
      (Zeiger + Laenge, Reihenfolge aus `ioctl_struct`). Damit lassen sich
      Windows-artige IOCTL-Treiber auf Linux fuzzen (erster Nutzer: HEVD).
      Erledigt in `src/kvr/targets/linux.py`.
- [ ] **Seed-Korpus** aus gueltigen ioctl-Argumenten je Ziel (legitime Aufrufe
      aufzeichnen oder von Hand bauen) nach `corpus/` legen — die Engine laedt
      den Korpus beim Start (`corpus.load_entries`).
- [ ] **Struktur-/Grammatik-Mutator**: ein optionaler, feld-bewusster Mutator,
      der Struct-Layouts kennt (Laengenfelder konsistent halten, Pointer-/
      Handle-Felder gesondert behandeln). Heute ist der Mutator generisch
      byte-orientiert (`src/kvr/fuzzing/mutator.py`). Das ist die groesste
      inhaltliche Erweiterung und sinnvoll als eigener Arbeitsschritt.

## Saeule 3 — Durchsatz & Skalierung (Framework-Erweiterung)

Echte Bugs brauchen lange Laeufe und Parallelitaet:

- [ ] **Parallele VMs**: Der Orchestrator faehrt heute eine VM
      (`virtualisation/main.py`). Mehrere Gaeste mit geteiltem/zusammengefuehrtem
      Korpus wuerden den Durchsatz vervielfachen.
- [ ] **KCOV-Filterung pro Subsystem**, damit Coverage-Feedback nicht im
      restlichen Kernel verwaessert.
- [ ] **Langzeit-Betrieb**: Restore-Schleife (`--restore-rounds`) ist da;
      sinnvoll waeren noch Korpus-Zusammenfuehrung ueber Laeufe und periodisches
      `kvr minimize`.

---

## Empfohlene Reihenfolge

1. ~~**HEVD-Linux als Referenzziel** einrichten~~ — erledigt, inkl. indirektem
   ioctl-Modus ([hevd-linux.md](hevd-linux.md)).
2. **Seed-Korpus + Dictionary** fuer dieses Ziel aufbauen (Saeule 2, ohne
   neuen Code — erst damit zeigt sich, wie weit generisches Fuzzing kommt).
3. **Struktur-bewusster Mutator** (Saeule 2, Code) — die inhaltlich groesste
   Erweiterung, eigener Arbeitsschritt/Branch.
4. **Parallele VMs** (Saeule 3, Code) — Durchsatz, wenn die Qualitaet stimmt.

Die Punkte 3 und 4 sind jeweils eigenstaendige Entwicklungsschritte und am
besten in eigenen Branches umzusetzen. Dieses Dokument ist die Vorbereitung;
die Umsetzung von 3/4 ist bewusst noch nicht erfolgt.
