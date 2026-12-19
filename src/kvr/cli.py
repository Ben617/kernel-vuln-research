"""Kommandozeilen-Schnittstelle (Typer).

Befehle:
    kvr version              Version anzeigen
    kvr targets              verfuegbare Ziele auflisten
    kvr fuzz   [opts]        Fuzzing-Lauf starten
    kvr triage [opts]        Crash-Verzeichnis auswerten
    kvr report --crash FILE  Report aus einem Crash erzeugen
    kvr minimize             Korpus auf coverage-aequivalente Teilmenge reduzieren
    kvr recon SRC...         Angriffsflaeche eines Treibers aus Quellen ableiten
"""

from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from kvr import __version__
from kvr.config import load_config
from kvr.core.session import Session
from kvr.fuzzing.corpus import Corpus
from kvr.fuzzing.scheduler import minimize_corpus
from kvr.logging_setup import setup_logging
from kvr.reporting.report import write_report, write_summary
from kvr.targets import available_targets
from kvr.triage import analyzer
from kvr.triage.crash import Crash

app = typer.Typer(
    help="kvr – Kernel Vulnerability Research (nur fuer autorisierte Ziele!)",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()


def _load(config_path: Path | None) -> Session:
    cfg = load_config(config_path)
    setup_logging(cfg.logging.level, cfg.logging.file)
    return Session(cfg)


@app.command()
def version() -> None:
    """Version anzeigen."""
    console.print(f"kvr {__version__}")


@app.command()
def targets() -> None:
    """Verfuegbare Fuzzing-Ziele auflisten."""
    table = Table(title="Verfuegbare Targets")
    table.add_column("Name", style="cyan")
    for name in available_targets():
        table.add_row(name)
    console.print(table)


@app.command()
def fuzz(
    os_name: str = typer.Option(None, "--os", help="Ziel-OS (linux|windows|stub)."),
    iterations: int | None = typer.Option(None, help="Max. Testfaelle (0 = unbegrenzt)."),
    coverage: bool | None = typer.Option(
        None, "--coverage/--no-coverage", help="KCOV-Coverage-Feedback (Linux, root)."
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Nur Schleife testen, nichts ausfuehren."),
    config_path: Path | None = typer.Option(None, "--config", "-c", help="Pfad zur Config."),
) -> None:
    """Fuzzing-Lauf starten (nur gegen autorisierte/isolierte Ziele!)."""
    session = _load(config_path)
    if iterations is not None:
        session.config.fuzzing.iterations = iterations
    if coverage is not None:
        session.config.fuzzing.coverage = coverage

    console.print(f"[bold]Engagement:[/] {session.config.engagement.name} "
                  f"({session.config.engagement.authorization})")
    try:
        target = session.build_target(os_name)
        engine = session.build_engine(target, dry_run=dry_run)
        stats = engine.run()
    except RuntimeError as exc:
        console.print(f"[red]Abbruch:[/] {exc}")
        raise typer.Exit(code=1) from exc

    msg = (
        f"[green]Lauf beendet[/]: {stats.executions} Ausfuehrungen, "
        f"[red]{stats.crashes} Crashes[/], {stats.timeouts} Timeouts."
    )
    if stats.coverage:
        msg += f" Coverage: {stats.coverage} PCs, {stats.new_finds} Funde."
    console.print(msg)


@app.command()
def triage(
    min_severity: str | None = typer.Option(None, help="low|medium|high|critical."),
    as_json: bool = typer.Option(
        False, "--json", help="Ergebnis als JSON ausgeben (inkl. Bewertung)."
    ),
    config_path: Path | None = typer.Option(None, "--config", "-c"),
) -> None:
    """Gespeicherte Crashes analysieren, deduplizieren und einstufen."""
    session = _load(config_path)
    tri = session.config.triage
    crashes = analyzer.triage_dir(
        session.crashes_dir,
        dedup=tri.dedup,
        min_severity=min_severity or tri.min_severity,
    )

    if as_json:
        import json

        payload = [
            {
                "id": c.id,
                "os": c.os,
                "target": c.target,
                "severity": c.severity,
                "exploitability": c.exploitability,
                "dedup_hash": c.dedup_hash,
                "assessment": c.assessment.to_dict() if c.assessment else None,
            }
            for c in crashes
        ]
        console.print_json(json.dumps(payload))
        return

    if not crashes:
        console.print("[yellow]Keine passenden Crashes gefunden.[/]")
        raise typer.Exit()

    table = Table(title=f"Triage – {len(crashes)} eindeutige Crashes")
    table.add_column("ID", style="cyan")
    table.add_column("OS")
    table.add_column("Severity", style="magenta")
    table.add_column("Exploit", style="yellow")
    table.add_column("Grund", style="red")
    table.add_column("Art")
    table.add_column("Dedup-Hash")
    for c in crashes:
        cause = c.assessment.cause if c.assessment else "-"
        mech = c.assessment.mechanism if c.assessment else "-"
        table.add_row(c.id, c.os, c.severity, c.exploitability, cause, mech, c.dedup_hash)
    console.print(table)


@app.command()
def report(
    crash: Path | None = typer.Option(
        None, "--crash", help="Pfad zur <id>.json eines einzelnen Crashes."
    ),
    all_crashes: bool = typer.Option(
        False, "--all", help="Alle Crashes triagieren + Einzelreports + Uebersicht."
    ),
    recon_src: Path | None = typer.Option(
        None, "--recon-src",
        help="Treiber-Quellen/-Verzeichnis fuer den statischen Recon-Querverweis.",
    ),
    config_path: Path | None = typer.Option(None, "--config", "-c"),
) -> None:
    """Markdown-Report(s) aus Crashes erzeugen.

    ``--crash`` fuer einen einzelnen Crash, ``--all`` fuer alle (deduplizierte
    Einzelreports + ``report-summary.md``). ``--recon-src`` blendet passende
    statische Heuristik-Zeiger der Fehlerfunktion als Querverweis ein.
    """
    session = _load(config_path)
    eng = session.config.engagement

    findings = None
    if recon_src:
        from kvr.recon.source import recon_sources
        findings = recon_sources([str(recon_src)]).findings

    if all_crashes:
        tri = session.config.triage
        crashes = analyzer.triage_dir(
            session.crashes_dir, dedup=tri.dedup, min_severity=tri.min_severity
        )
        if not crashes:
            console.print("[yellow]Keine passenden Crashes gefunden.[/]")
            raise typer.Exit()
        counts = analyzer.dedup_counts(session.crashes_dir)
        for c in crashes:
            write_report(c, eng, session.reports_dir, findings)
        spath = write_summary(crashes, eng, session.reports_dir, counts=counts)
        console.print(
            f"[green]{len(crashes)} Einzelreport(s) + Uebersicht geschrieben:[/] {spath}"
        )
        return

    if crash is None:
        console.print("[red]--crash <datei> oder --all angeben.[/]")
        raise typer.Exit(code=2)
    obj = analyzer.analyze(Crash.from_meta_file(crash))
    path = write_report(obj, eng, session.reports_dir, findings)
    console.print(f"[green]Report geschrieben:[/] {path}")


@app.command()
def minimize(
    config_path: Path | None = typer.Option(None, "--config", "-c"),
) -> None:
    """Korpus minimieren: redundante Eingaben (ohne neue Coverage) entfernen."""
    session = _load(config_path)
    corpus = Corpus(session.corpus_dir)
    entries = corpus.load_entries()
    cov_entries = [e for e in entries if e.coverage]
    if not cov_entries:
        console.print("[yellow]Keine Coverage-Metadaten im Korpus – nichts zu minimieren.[/]")
        raise typer.Exit()

    kept = {e.path for e in minimize_corpus(cov_entries)}
    removed = 0
    for entry in cov_entries:
        if entry.path not in kept and entry.path is not None:
            corpus.remove(entry.path)
            removed += 1
    console.print(
        f"[green]Minimiert[/]: {len(cov_entries)} coverage-Eingaben -> {len(kept)} "
        f"({removed} entfernt)."
    )


@app.command()
def recon(
    source: list[Path] | None = typer.Argument(
        None, help="Treiber-Quellen (.h/.c oder Verzeichnisse)."
    ),
    module: Path | None = typer.Option(
        None, "--module", help="Kompiliertes .ko auswerten (Extraktor B, ohne Quellen)."
    ),
    out: Path | None = typer.Option(
        None, "--out", help="Config-Fragment hierhin schreiben (sonst nach stdout)."
    ),
    dict_out: Path | None = typer.Option(
        None, "--dict", help="Zielspezifisches Dictionary hierhin schreiben."
    ),
) -> None:
    """Angriffsflaeche eines Treibers statisch ableiten (Quellen oder .ko).

    Aus Quellen: ioctl-Codes, Deskriptor-Struct, Geraete-Knoten, Magic-Werte und
    Heuristik-Zeiger. Aus einem ``.ko`` (``--module``): Codes aus dem Disassembly,
    Device aus den Strings. Reine Lese-Analyse (nichts wird ausgefuehrt/geladen);
    das Ergebnis ist ein VORSCHLAG – vor dem Fuzzing sichten.
    """
    from kvr.recon.binary import recon_binary
    from kvr.recon.emit import emit_config_fragment, emit_dict, emit_findings
    from kvr.recon.source import recon_sources

    if module:
        result = recon_binary(module)
    elif source:
        result = recon_sources([str(p) for p in source])
    else:
        console.print("[red]Entweder Quellen (Argument) oder --module angeben.[/]")
        raise typer.Exit(code=2)

    fragment = emit_config_fragment(result)
    if out:
        out.write_text(fragment, encoding="utf-8")
        console.print(f"[green]Config-Fragment geschrieben:[/] {out}")
    else:
        # Verbatim ausgeben: eckige Klammern (ioctl_struct) sind kein Rich-Markup.
        console.print(fragment, markup=False, highlight=False)
    if dict_out:
        dict_out.write_text(emit_dict(result), encoding="utf-8")
        console.print(f"[green]Dictionary geschrieben:[/] {dict_out}")
    if result.findings:
        console.print(emit_findings(result), markup=False, highlight=False)
    if result.os == "windows":
        console.print(
            f"[bold]{len(result.win_ioctls)} CTL_CODE(s)[/] (windows), "
            f"driver_symlink={result.driver_symlink or '?'}, "
            f"{len(result.findings)} Heuristik-Zeiger"
        )
    else:
        console.print(
            f"[bold]{len(result.ioctls)} ioctl-Code(s)[/], "
            f"device={result.device or '?'}, descriptor={result.descriptor or '-'}, "
            f"{len(result.findings)} Heuristik-Zeiger"
        )
    for note in result.notes:
        console.print(f"[yellow]Hinweis:[/] {note}")


if __name__ == "__main__":
    app()
