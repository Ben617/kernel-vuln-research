"""Kommandozeilen-Schnittstelle (Typer).

Befehle:
    kvr version              Version anzeigen
    kvr targets              verfuegbare Ziele auflisten
    kvr fuzz   [opts]        Fuzzing-Lauf starten
    kvr triage [opts]        Crash-Verzeichnis auswerten
    kvr report --crash FILE  Report aus einem Crash erzeugen
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from kvr import __version__
from kvr.config import load_config
from kvr.core.session import Session
from kvr.logging_setup import setup_logging
from kvr.targets import available_targets
from kvr.triage import analyzer
from kvr.triage.crash import Crash
from kvr.reporting.report import write_report

app = typer.Typer(
    help="kvr – Kernel Vulnerability Research (nur fuer autorisierte Ziele!)",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()


def _load(config_path: Optional[Path]) -> Session:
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
    iterations: Optional[int] = typer.Option(None, help="Max. Testfaelle (0 = unbegrenzt)."),
    coverage: Optional[bool] = typer.Option(
        None, "--coverage/--no-coverage", help="KCOV-Coverage-Feedback (Linux, root)."
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Nur Schleife testen, nichts ausfuehren."),
    config_path: Optional[Path] = typer.Option(None, "--config", "-c", help="Pfad zur Config."),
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
        raise typer.Exit(code=1)

    msg = (
        f"[green]Lauf beendet[/]: {stats.executions} Ausfuehrungen, "
        f"[red]{stats.crashes} Crashes[/], {stats.timeouts} Timeouts."
    )
    if stats.coverage:
        msg += f" Coverage: {stats.coverage} PCs, {stats.new_finds} Funde."
    console.print(msg)


@app.command()
def triage(
    min_severity: Optional[str] = typer.Option(None, help="low|medium|high|critical."),
    config_path: Optional[Path] = typer.Option(None, "--config", "-c"),
) -> None:
    """Gespeicherte Crashes analysieren, deduplizieren und einstufen."""
    session = _load(config_path)
    tri = session.config.triage
    crashes = analyzer.triage_dir(
        session.crashes_dir,
        dedup=tri.dedup,
        min_severity=min_severity or tri.min_severity,
    )

    if not crashes:
        console.print("[yellow]Keine passenden Crashes gefunden.[/]")
        raise typer.Exit()

    table = Table(title=f"Triage – {len(crashes)} eindeutige Crashes")
    table.add_column("ID", style="cyan")
    table.add_column("OS")
    table.add_column("Severity", style="magenta")
    table.add_column("Dedup-Hash")
    for c in crashes:
        table.add_row(c.id, c.os, c.severity, c.dedup_hash)
    console.print(table)


@app.command()
def report(
    crash: Path = typer.Option(..., "--crash", help="Pfad zur <id>.json des Crashes."),
    config_path: Optional[Path] = typer.Option(None, "--config", "-c"),
) -> None:
    """Markdown-Report aus einem Crash erzeugen."""
    session = _load(config_path)
    obj = analyzer.analyze(Crash.from_meta_file(crash))
    path = write_report(obj, session.config.engagement, session.reports_dir)
    console.print(f"[green]Report geschrieben:[/] {path}")


if __name__ == "__main__":
    app()
