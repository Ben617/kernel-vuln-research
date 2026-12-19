"""Markdown-Report fuer eine Bug-Bounty-/Disclosure-Einreichung.

Erzeugt aus einem analysierten Crash ein strukturiertes Markdown-Dokument und
optional einen Uebersichts-Report ueber mehrere Crashes (Triage-Sicht). Der
autorisierte Scope wird aus der Engagement-Konfiguration uebernommen.

Die automatisch gefuellten Abschnitte (Zusammenfassung, Auswirkung, erwartetes
Verhalten, Severity-Begruendung) leiten sich aus der Klassifizierung ab und sind
als **Heuristik** zu verstehen – vor einer Einreichung pruefen.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from kvr.config import EngagementConfig
from kvr.recon.heuristics import Finding
from kvr.triage.analyzer import extract_frames
from kvr.triage.crash import Crash

_TEMPLATE = """# Vulnerability Report – {crash_id}

- **Datum:** {date}
- **Betroffenes OS / Ziel:** {os} – {target}
- **Severity (vorlaeufig):** {severity}
- **Exploitability (Heuristik):** {exploitability}
- **Dedup-Hash:** `{dedup}`

## Klassifizierung
{classification}

## Engagement / Autorisierung
- **Programm:** {eng_name}
- **Autorisierung:** {eng_auth}
- **Scope-Hinweise:** {eng_scope}

## Zusammenfassung
{summary}

## Reproduktion
1. Testumgebung: isolierte VM (Details ergaenzen: Kernel-Version, Build).
2. Eingabedatei: `{input_name}` ({input_size} Bytes).
3. Testfall an das Ziel uebergeben (Interface: siehe oben).
{trigger}
## Beobachtetes Verhalten
```
{output}
```
{frames}
## Erwartetes Verhalten
{expected}

## Auswirkung
{impact}
{xref}
## Artefakte
{artifacts}

## Hinweise zur verantwortungsvollen Offenlegung
Dieser Befund wurde in einer isolierten Testumgebung im Rahmen des oben
genannten, autorisierten Scopes erzeugt.
"""

# cause-Teilstring -> (Auswirkungstext, Kurzbegriff fuer die Severity-Begruendung).
_IMPACT: list[tuple[str, tuple[str, str]]] = [
    ("stack-out-of-bounds",
     ("Ueberschreiben des Kernel-Stacks – Kontrollfluss-Hijack und damit lokale "
      "Rechteausweitung (LPE) moeglich.", "Stack-Korruption")),
    ("out-of-bounds",
     ("Schreib-/Lesezugriff ausserhalb der Allokation – Heap-Korruption, je nach "
      "Kontrolle bis zur lokalen Rechteausweitung (LPE).", "Heap-Korruption")),
    ("use-after-free",
     ("Zugriff auf bereits freigegebenen Speicher – je nach Reclaim LPE.",
      "Use-after-free")),
    ("double-free",
     ("Doppelte Freigabe – Heap-Metadaten-Korruption.", "Double-free")),
    ("integer-overflow",
     ("Integer-Ueberlauf in einer Groessenberechnung – kann eine zu kleine "
      "Allokation und einen Folge-Ueberlauf ausloesen.", "Integer-Overflow")),
    ("uninit",
     ("Nutzung uninitialisierten Kernel-Speichers – Information-Leak moeglich.",
      "Info-Leak")),
    ("null",
     ("Dereferenzierung eines Nullzeigers – i.d.R. Denial-of-Service (Kernel-Panik).",
      "NULL-Deref/DoS")),
]
_IMPACT_FALLBACK = (
    "Speichersicherheitsverletzung im Kernel – mindestens Denial-of-Service, "
    "Auswirkung je nach Kontrolle hoeher.", "Speicherfehler")


def _impact_for(cause: str) -> tuple[str, str]:
    c = cause.lower()
    for needle, value in _IMPACT:
        if needle in c:
            return value
    return _IMPACT_FALLBACK


def _render_classification(crash: Crash) -> str:
    """Den Bewertungsblock (Grund/Art/Fehlereingabe) als Markdown bauen."""
    a = crash.assessment
    if a is None:
        return "- (nicht bewertet)"
    lines = [
        f"- **Grund (Bug-Klasse):** {a.cause}",
        f"- **Art (Mechanismus):** {a.mechanism}",
        f"- **Zugriff:** {a.access}"
        + (f", Groesse {a.access_size} B" if a.access_size is not None else ""),
        f"- **Speicherregion:** {a.region}",
        f"- **Fehlerfunktion:** {a.fault_function or 'n/a'}",
        f"- **Konfidenz:** {a.confidence}",
    ]
    ip = a.input_profile
    if ip is not None:
        sel = f"0x{ip.selector:08x}" if ip.selector is not None else "n/a"
        lines.append(
            f"- **Fehlereingabe:** {ip.size} B, "
            f"{'strukturiert' if ip.looks_structured else 'zufaellig'} "
            f"(Entropie {ip.entropy} Bit/Byte, druckbar {int(ip.printable_ratio * 100)}%, "
            f"laengster Run {ip.max_run}, Selektor {sel})"
        )
    return "\n".join(lines)


def _summary_text(crash: Crash) -> str:
    """Zusammenfassung aus der Klassifizierung (sonst Platzhalter)."""
    a = crash.assessment
    if a is None:
        return "<!-- Kurze Beschreibung der Schwachstelle in 2-3 Saetzen. -->"
    impact, _ = _impact_for(a.cause)
    where = f" in `{a.fault_function}`" if a.fault_function else ""
    acc = f" ({a.access}" + (f", {a.access_size} B" if a.access_size is not None else "") + ")" \
        if a.access != "unknown" else ""
    return (
        f"Das Ziel `{crash.target}` zeigt eine **{a.cause}**{where}{acc}, erkannt ueber "
        f"{a.mechanism}. {impact} _(automatisch aus der Klassifizierung – pruefen.)_"
    )


def _expected_text(crash: Crash) -> str:
    a = crash.assessment
    base = ("Der Treiber sollte die Groesse und Grenzen der Nutzereingabe pruefen "
            "und ungueltige Anfragen ablehnen (z.B. `-EINVAL`), statt ")
    if a is None:
        return base + "den Speicher unkontrolliert zu verarbeiten."
    tail = {
        "write": "ausserhalb des Zielpuffers zu schreiben.",
        "read": "ausserhalb der Allokation zu lesen.",
        "exec": "nicht-validierten Code-/Datenfluss auszufuehren.",
    }.get(a.access, "den Speicher unkontrolliert zu verarbeiten.")
    return base + tail


def _impact_text(crash: Crash) -> str:
    a = crash.assessment
    if a is None:
        return "<!-- DoS / LPE / Info-Leak? Begruendung fuer die Severity. -->"
    impact, short = _impact_for(a.cause)
    return (
        f"{impact}\n\n"
        f"**Severity-Begruendung (Heuristik):** als `{crash.severity}` eingestuft – "
        f"{short}, Exploitability-Heuristik `{crash.exploitability}`."
    )


def _trigger_text(crash: Crash) -> str:
    """Ausloeser-Eingabe aufbereiten: Selektor + Hexdump der ersten Bytes."""
    a = crash.assessment
    sel_line = ""
    if a is not None and a.input_profile is not None and a.input_profile.selector is not None:
        sel = a.input_profile.selector
        sel_line = (f"   - Selektor (erste 4 Bytes LE): `0x{sel:08x}`; Byte 0 "
                    f"`0x{sel & 0xFF:02x}` waehlt i.d.R. den ioctl-Handler.\n")
    dump = ""
    if crash.input_path is not None:
        try:
            head = Path(crash.input_path).read_bytes()[:16]
        except OSError:
            head = b""
        if head:
            hex_bytes = " ".join(f"{b:02x}" for b in head)
            dump = f"   - Erste Bytes: `{hex_bytes}`\n"
    if not sel_line and not dump:
        return ""
    return "4. Ausloeser-Eingabe:\n" + sel_line + dump


def _frames_text(crash: Crash) -> str:
    """Aufbereiteter Stack-Trace: die obersten Frames als Liste."""
    frames = extract_frames(crash.output, limit=6)
    if not frames:
        return ""
    lines = ["### Aufbereiteter Trace (oberste Frames)"]
    lines += [f"{i}. `{fr}`" for i, fr in enumerate(frames, start=1)]
    return "\n".join(lines) + "\n"


def _xref_text(crash: Crash, findings: list[Finding] | None) -> str:
    """Recon-Querverweis: statische Heuristik-Zeiger in der Fehlerfunktion."""
    a = crash.assessment
    if not findings or a is None or not a.fault_function:
        return ""
    func = a.fault_function
    hits = [f for f in findings if f.function and f.function == func]
    if not hits:
        return ""
    lines = [
        "## Recon-Querverweis (statisch)",
        f"Statische Heuristik-Zeiger in der Fehlerfunktion `{func}`:",
    ]
    for f in hits:
        lines.append(f"- [{f.kind}] Zeile {f.line}: {f.detail}")
        lines.append(f"  `{f.snippet}`")
    return "\n".join(lines) + "\n"


def render_report(
    crash: Crash, engagement: EngagementConfig,
    findings: list[Finding] | None = None,
) -> str:
    """Markdown-Report als String erzeugen.

    ``findings`` (optional, aus ``kvr recon``) blendet passende statische
    Heuristik-Zeiger der Fehlerfunktion als Querverweis ein.
    """
    if crash.artifacts:
        artifacts = "\n".join(f"- **{k}:** {v}" for k, v in crash.artifacts.items())
    else:
        artifacts = "- (keine)"

    frames = _frames_text(crash)
    xref = _xref_text(crash, findings)
    trigger = _trigger_text(crash)
    return _TEMPLATE.format(
        classification=_render_classification(crash),
        crash_id=crash.id,
        date=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        os=crash.os,
        target=crash.target,
        severity=crash.severity,
        exploitability=crash.exploitability,
        dedup=crash.dedup_hash or "n/a",
        eng_name=engagement.name,
        eng_auth=engagement.authorization,
        eng_scope=engagement.scope_notes or "-",
        input_name=crash.input_path.name if crash.input_path else "n/a",
        input_size=crash.input_size,
        summary=_summary_text(crash),
        trigger=(trigger + "\n") if trigger else "",
        output=crash.output or "(keine Ausgabe erfasst)",
        frames=("\n" + frames) if frames else "",
        expected=_expected_text(crash),
        impact=_impact_text(crash),
        xref=("\n" + xref) if xref else "",
        artifacts=artifacts,
    )


def write_report(
    crash: Crash, engagement: EngagementConfig, out_dir: Path,
    findings: list[Finding] | None = None,
) -> Path:
    """Report rendern und als Datei speichern. Pfad zurueckgeben."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"report-{crash.id}.md"
    path.write_text(render_report(crash, engagement, findings), encoding="utf-8")
    return path


# -- Uebersichts-/Index-Report ----------------------------------------------
@dataclass
class _Counter:
    by_severity: dict[str, int]
    by_cause: dict[str, int]


def _tally(crashes: list[Crash]) -> _Counter:
    sev: dict[str, int] = {}
    cause: dict[str, int] = {}
    for c in crashes:
        sev[c.severity] = sev.get(c.severity, 0) + 1
        name = c.assessment.cause if c.assessment else "unknown"
        cause[name] = cause.get(name, 0) + 1
    return _Counter(sev, cause)


_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}


def render_summary(
    crashes: list[Crash], engagement: EngagementConfig,
    *, counts: dict[str, int] | None = None,
) -> str:
    """Uebersichts-Report ueber mehrere (deduplizierte) Crashes.

    ``counts`` (dedup-Hash -> Haeufigkeit) blendet pro Eintrag die Anzahl der
    zusammengefassten Crashes ein.
    """
    tally = _tally(crashes)
    date = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# Crash-Uebersicht",
        "",
        f"- **Datum:** {date}",
        f"- **Programm:** {engagement.name}",
        f"- **Eindeutige Crashes:** {len(crashes)}",
    ]
    if counts:
        lines.append(f"- **Rohe Crashes gesamt:** {sum(counts.values())}")

    lines += ["", "## Verteilung", "", "**Severity:** " + (", ".join(
        f"{k}: {tally.by_severity[k]}"
        for k in sorted(tally.by_severity, key=lambda s: _SEV_RANK.get(s, 0), reverse=True)
    ) or "–")]
    lines.append("")
    lines.append("**Bug-Klasse:** " + (", ".join(
        f"{k}: {v}" for k, v in sorted(tally.by_cause.items(), key=lambda kv: -kv[1])
    ) or "–"))

    lines += ["", "## Crashes", "",
              "| ID | Severity | Exploit | Bug-Klasse | Funktion | Anzahl | Report |",
              "|----|----------|---------|------------|----------|--------|--------|"]
    for c in crashes:
        a = c.assessment
        cause = a.cause if a else "-"
        func = (a.fault_function if a and a.fault_function else "-")
        n = counts.get(c.dedup_hash, 1) if counts else 1
        lines.append(
            f"| {c.id} | {c.severity} | {c.exploitability} | {cause} | "
            f"`{func}` | {n} | [report-{c.id}.md](report-{c.id}.md) |"
        )

    lines += ["", "## Hinweis",
              "Automatisch aus der Triage erzeugt; Einstufungen sind Heuristik. "
              "Alles in isolierter Testumgebung im autorisierten Scope entstanden.", ""]
    return "\n".join(lines)


def write_summary(
    crashes: list[Crash], engagement: EngagementConfig, out_dir: Path,
    *, counts: dict[str, int] | None = None,
) -> Path:
    """Uebersichts-Report schreiben. Pfad zurueckgeben."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "report-summary.md"
    path.write_text(render_summary(crashes, engagement, counts=counts), encoding="utf-8")
    return path
