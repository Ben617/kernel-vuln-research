# Stufe A: Scharfer Lauf gegen den Uebungstreiber `kvr_vuln`

Schritt-fuer-Schritt vom leeren System bis zum laufenden, coverage-gefuehrten
KASAN-Fuzzing gegen den absichtlich verwundbaren Treiber `kvr_vuln` in einer
**isolierten VirtualBox-VM**.

> ⚠️ **Nur in einer Wegwerf-VM.** `kvr_vuln` ist absichtlich verwundbar
> (Slab-OOB-Write, Use-after-free). Niemals auf dem Host oder einem produktiven
> Kernel laden. Ein Treffer bringt den Gast-Kernel zum Absturz (Oops/Panic) —
> genau das ist gewollt, aber nur im Gast.

Fuer **echte** Ziele (anderer Treiber, Bug-Bounty-Scope) siehe
[stufe-b-plan.md](stufe-b-plan.md). Fuer die generische Variante (andere
Hypervisoren, Windows) siehe [VM-SETUP.md](VM-SETUP.md).

---

## Ueberblick

Es gibt drei Bausteine, die **einmal** vorbereitet werden, danach laeuft alles
ueber einen Befehl:

1. **Base-Image** — eine Ubuntu-Cloud-VM in VirtualBox (SSH + User `kvr`).
2. **KASAN/KCOV-Kernel** als `.deb` — auf einem Build-Host gebaut (~1–3 h).
3. **Config** — `config/config.yaml`, abgeleitet aus der mitgelieferten Vorlage.

Der Orchestrator `virtualisation.main` erledigt dann pro Lauf: VM-Kopie
hochfahren → kvr + KASAN-Kernel + `kvr_vuln` installieren → Snapshot ziehen →
fuzzen → Crashes/Korpus herausziehen → triagieren → VM entfernen.

---

## Voraussetzungen (Host)

```bash
# VirtualBox + Tools zum Bauen des Seed-ISO (cloud-init NoCloud)
sudo apt-get install -y virtualbox genisoimage openssh-client
# Python-Umgebung des Projekts
python -m venv .venv && . .venv/bin/activate && pip install -e .
```

Pruefen, dass der Orchestrator VirtualBox erkennt:

```bash
python -m virtualisation.main --detect-only
```

---

## Schritt 1 — Base-Image bauen (einmalig)

Ziel: eine VirtualBox-VM mit Ubuntu Server (cloud-init-faehiges Cloud-Image),
SSH aktiv, User `kvr` mit deinem SSH-Key. Der Orchestrator legt pro Lauf eine
**Kopie** dieses Images an und laesst das Original unberuehrt.

1. Ubuntu-Cloud-Image (`.img`) holen und in VDI wandeln, oder eine normale
   Server-ISO installieren. Wichtig ist nur: **cloud-init NoCloud** wird vom
   Seed-ISO versorgt, das der Orchestrator selbst erzeugt.
2. SSH-Schluessel erzeugen, falls noch keiner da ist:

   ```bash
   ssh-keygen -t ed25519 -f ~/.ssh/kvr_vm -N ""
   ```

3. VM in VirtualBox anlegen, Netzwerk mit Portweiterleitung Host `2222` →
   Gast `22` (der Default von `--ssh-port`), Image als Basisplatte einhaengen.
4. Sauberen Zustand pruefen: VM startet, `ssh -p 2222 kvr@localhost` klappt.
5. VM herunterfahren. **Nicht** weiter von Hand einrichten — Kernel und Treiber
   kommen automatisch pro Lauf.

> Alternativ ein bereits vorhandenes `.vdi`/`.vmdk` verwenden und per `--image`
> uebergeben. Images werden **nie** ins Repo committet (siehe `.gitignore`).

---

## Schritt 2 — KASAN/KCOV-Kernel bauen (einmalig, Build-Host)

Ohne KASAN laedt `kvr_vuln` zwar, aber der Speicherfehler wird nicht
zuverlaessig gemeldet. Deshalb braucht der Gast einen Kernel mit
`CONFIG_KASAN=y` und `CONFIG_KCOV=y`.

Auf einem **leistungsfaehigen Build-Host** (nicht im Fuzzing-Gast):

```bash
# Kernel-Quellen einer stabilen Version holen und entpacken, dann:
virtualisation/scripts/build-kasan-kernel.sh /pfad/zum/linux-6.x ./kernel-out
```

Das Skript legt das Fragment [kasan-kcov.config](../virtualisation/scripts/kasan-kcov.config)
ueber die `.config` und baut `.deb`-Pakete nach `./kernel-out/`. Das dauert je
nach Hardware ~1–3 h. Warum der Build ueberhaupt noetig ist, steht unten unter
[„Warum selbst kompilieren?"](#warum-selbst-kompilieren).

Ergebnis: eine Datei wie `kernel-out/linux-image-6.x-kasan_*.deb`.

---

## Schritt 3 — Config anlegen

```bash
cp config/config.linux-vuln.example.yaml config/config.yaml
```

Die Vorlage zielt bereits auf `kvr_vuln`:

```yaml
target:
  os: linux
  linux:
    interface: ioctl
    device: /dev/kvr-vuln
    ioctl_requests: [19201, 19202]   # 0x4b01 = OOB-Write, 0x4b02 = UAF
    kmsg: true                        # KASAN-Reports via /dev/kmsg (root)
fuzzing:
  iterations: 50000
  coverage: true                      # KCOV
```

`config/config.yaml` ist gitignored und wird in den Gast kopiert.

---

## Schritt 4 — Lauf starten

Erst den Kommandoplan ansehen (fuehrt nichts aus):

```bash
python -m virtualisation.main \
  --os linux \
  --image ~/VirtualBox\ VMs/kvr-base/kvr-base.vdi \
  --ssh-key ~/.ssh/kvr_vm \
  --kernel-deb kernel-out/linux-image-6.x-kasan_*.deb \
  --driver-setup virtualisation/scripts/setup-vuln-mod.sh \
  --restore-rounds 50 \
  --dry-run
```

Sieht der Plan gut aus, `--dry-run` weglassen und scharf starten:

```bash
python -m virtualisation.main \
  --os linux \
  --image ~/VirtualBox\ VMs/kvr-base/kvr-base.vdi \
  --ssh-key ~/.ssh/kvr_vm \
  --kernel-deb kernel-out/linux-image-6.x-kasan_*.deb \
  --driver-setup virtualisation/scripts/setup-vuln-mod.sh \
  --restore-rounds 50
```

Was dabei passiert:

- Image wird **kopiert**, VM hochgefahren, auf SSH gewartet.
- KASAN-Kernel-`.deb` installiert, Gast rebootet in den neuen Kernel.
- `setup-vuln-mod.sh` baut und laedt `kvr_vuln`, legt `/dev/kvr-vuln` an.
- kvr wird installiert, **danach** der Snapshot `pre-fuzz` gezogen.
- Pro Runde wird gefuzzt; findet KASAN einen Fehler, wird die VM auf `pre-fuzz`
  zurueckgesetzt (`--restore-rounds`) und mit erhaltenem Korpus weitergemacht.
- Crashes und Korpus landen unter `vm-results/` auf dem Host.

### Wichtige Flags

| Flag | Zweck |
|------|-------|
| `--restore-rounds N` | N Runden; VM nach jedem Crash auf `pre-fuzz` zuruecksetzen. Impliziert `--snapshot`. |
| `--snapshot` | Nur Snapshot anlegen (ohne Restore-Schleife). |
| `--iterations N` | Testfaelle pro Runde (Default 20000, 0 = unbegrenzt). |
| `--no-coverage` | KCOV-Feedback abschalten (schneller, aber blind). |
| `--keep` | VM nach dem Lauf **nicht** loeschen (zum Nachsehen). |
| `--reuse-base-image` | Image nicht erneut kopieren (schnellerer Wiederanlauf). |
| `--results DIR` | Host-Zielordner fuer Ergebnisse (Default `vm-results`). |

---

## Schritt 5 — Ergebnisse auswerten (Host)

```bash
# Crashes dedupliziert und bewertet auflisten:
.venv/bin/kvr triage --min-severity low

# Einen Crash als Markdown-Report aufbereiten:
.venv/bin/kvr report --crash vm-results/crashes/<id>.json

# Korpus auf coverage-aequivalente Teilmenge reduzieren:
.venv/bin/kvr minimize
```

`vm-results/crashes/<id>.bin` ist die Repro-Eingabe, `<id>.json` die Metadaten
(inkl. KASAN-Ausschnitt und Bewertung durch das Triage-Modul).

---

## Erwartetes Ergebnis (Funktionstest)

`kvr_vuln` ist so gebaut, dass KASAN zuverlaessig anspringt. Ein erfolgreicher
Stufe-A-Lauf sollte innerhalb kurzer Zeit mindestens einen Crash mit einem
KASAN-Report der Art `slab-out-of-bounds Write` (ioctl 0x4b01) bzw.
`use-after-free Write` (0x4b02) liefern. Bleibt das aus, ist meist eine der
Voraussetzungen nicht erfuellt:

- Laeuft im Gast wirklich der KASAN-Kernel? (`uname -a`, sollte `kasan` o.ae.
  zeigen; `dmesg | grep -i kasan`.)
- Ist `/dev/kvr-vuln` da? (`ls -l /dev/kvr-vuln`.)
- Ist `/dev/kmsg` als root lesbar und `kmsg: true` gesetzt?

---

## Warum selbst kompilieren?

Der fertige Distributions-Kernel (das, was auf dem Host laeuft) ist bewusst
**ohne** die Fuzzing-Instrumentierung gebaut, weil die im Alltag nur stoert:

- **KASAN** (Kernel Address Sanitizer) legt um jede Allokation „Redzones" und
  prueft bei **jedem** Speicherzugriff per Shadow-Memory, ob er gueltig ist.
  Das ist der Mechanismus, der Use-after-free und Out-of-bounds ueberhaupt
  sichtbar macht — kostet aber ~2–3x Laufzeit und viel RAM. Kein Distributor
  liefert das aktiviert aus.
- **KCOV** instrumentiert **jeden** Basic Block des Kernels, um dem Fuzzer
  Coverage-Feedback zu geben (welche Pfade eine Eingabe erreicht hat). Ohne das
  fuzzt man blind. Auch das ist in Produktions-Kerneln aus.
- Beides sind **Compile-Zeit**-Optionen (`CONFIG_KASAN`, `CONFIG_KCOV`). Man
  kann sie nicht nachtraeglich an einem fertigen Kernel einschalten — der Kernel
  muss mit diesen Flags neu uebersetzt werden. Deshalb der eigene Build.

Kurz: Der fertige Kernel koennte den Bug zwar *ausloesen*, aber nicht
zuverlaessig *melden* und gaebe dem Fuzzer keine Coverage. Der selbstgebaute
KASAN/KCOV-Kernel ist genau das Messinstrument, das Stufe A braucht.
