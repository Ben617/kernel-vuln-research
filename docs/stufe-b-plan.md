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
- [x] **Feld-bewusster Mutator**: ein optionales Eingabe-Layout
      (`fuzzing.structure`) zerlegt die Eingabe in typisierte Felder (Integer,
      Laengenfelder konsistent, variables Bytes-Feld) und mutiert gezielt einzelne
      Felder. Erledigt in `src/kvr/fuzzing/structure.py`; Doku:
      [structured-input.md](structured-input.md).
- [ ] **Echte Grammatik / abhaengige Felder**: verkettete Objekte, pro-ioctl-
      Layouts, gueltige Handle-/Pointer-Felder. Aufbauend auf dem Feld-Layout der
      naechste Ausbau.

## Saeule 3 — Durchsatz & Skalierung (Framework-Erweiterung)

Echte Bugs brauchen lange Laeufe und Parallelitaet:

- [x] **Parallele VMs**: `--parallel N` faehrt N Gaeste nebenlaeufig
      (`orchestrate_parallel`), jeder voellig unabhaengig — eigener Name
      `<name>-<i>`, SSH-Port `port+i`, Ergebnisordner `vm-<i>` (und damit
      eigener Klon/Snapshot/Serial-Log). Nach dem Lauf werden Crashes und
      Korpora in `results_dir/` zusammengefuehrt. Erledigt in
      `virtualisation/main.py`. (Live-Korpus-Austausch waehrend des Laufs waere
      der naechste Ausbau; heute wird pro Runde VM-intern und am Ende
      VM-uebergreifend zusammengefuehrt.)
- [x] **KCOV-Filterung pro Subsystem**: `fuzzing.kcov_filter_module` beschraenkt
      die Coverage auf den Adressbereich eines Moduls (aus
      `/sys/module/<name>/sections/.text` + `/proc/modules`), sodass das Feedback
      nicht im uebrigen Kernel verwaessert. Erledigt in `src/kvr/targets/_kcov.py`
      (`module_text_range`, `filter_pcs`) + `linux.py`; fuer HEVD voreingestellt.
- [x] **Langzeit-Betrieb**: Restore-Schleife (`--restore-rounds`) plus
      laufuebergreifender Korpus-Store `--corpus-store DIR` (vor dem Lauf in den
      Gast eingespielt, danach um neue Funde ergaenzt, Dedup per SHA-1; bei
      `--parallel` von allen VMs geteilt) und `kvr minimize`. Erledigt in
      `virtualisation/main.py` (`_merge_corpus`).

---

## Empfohlene Reihenfolge

1. ~~**HEVD-Linux als Referenzziel** einrichten~~ — erledigt, inkl. indirektem
   ioctl-Modus ([hevd-linux.md](hevd-linux.md)).
2. ~~**Seed-Korpus + Dictionary**~~ — erledigt: Dictionary `dicts/hevd-linux.txt`
   und Seed-Korpus `seeds/hevd/` (ueber `fuzzing.seed_dir`, s.
   [hevd-linux.md](hevd-linux.md)).
3. ~~**Feld-bewusster Mutator**~~ — erledigt
   ([structured-input.md](structured-input.md)).
4. ~~**Parallele VMs**~~ — erledigt (`--parallel N`, s. Saeule 3).

Offen bleiben in Saeule 3 die KCOV-Filterung pro Subsystem und der Langzeit-
Betrieb (Korpus-Zusammenfuehrung ueber Laeufe, periodisches `kvr minimize`)
sowie — neu — die statische Ziel-Analyse ([static-analysis-plan.md](static-analysis-plan.md)).
