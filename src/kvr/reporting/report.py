"""Markdown-Report fuer eine Bug-Bounty-/Disclosure-Einreichung.

Erzeugt aus einem analysierten Crash ein strukturiertes Markdown-Dokument. Der
autorisierte Scope wird aus der Engagement-Konfiguration uebernommen und mit
ausgegeben.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from kvr.config import EngagementConfig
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
<!-- Kurze Beschreibung der Schwachstelle in 2-3 Saetzen. -->

## Reproduktion
1. Testumgebung: isolierte VM (Details ergaenzen: Kernel-Version, Build).
2. Eingabedatei: `{input_name}` ({input_size} Bytes).
3. Testfall an das Ziel uebergeben (Interface: siehe oben).

## Beobachtetes Verhalten
```
{output}
```

## Erwartetes Verhalten
<!-- Was sollte stattdessen passieren. -->

## Auswirkung
<!-- DoS / LPE / Info-Leak? Begruendung fuer die Severity. -->

## Artefakte
{artifacts}

## Hinweise zur verantwortungsvollen Offenlegung
Dieser Befund wurde in einer isolierten Testumgebung im Rahmen des oben
genannten, autorisierten Scopes erzeugt.
"""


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


def render_report(crash: Crash, engagement: EngagementConfig) -> str:
    """Markdown-Report als String erzeugen."""
    if crash.artifacts:
        artifacts = "\n".join(f"- **{k}:** {v}" for k, v in crash.artifacts.items())
    else:
        artifacts = "- (keine)"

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
        output=crash.output or "(keine Ausgabe erfasst)",
        artifacts=artifacts,
    )


def write_report(crash: Crash, engagement: EngagementConfig, out_dir: Path) -> Path:
    """Report rendern und als Datei speichern. Pfad zurueckgeben."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"report-{crash.id}.md"
    path.write_text(render_report(crash, engagement), encoding="utf-8")
    return path
