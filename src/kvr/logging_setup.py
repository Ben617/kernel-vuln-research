"""Zentrales Logging-Setup auf Basis von rich."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Optional

from rich.logging import RichHandler

_CONFIGURED = False


def setup_logging(level: str = "INFO", logfile: Optional[str] = None) -> logging.Logger:
    """Root-Logger einmalig konfigurieren und `kvr`-Logger zurueckgeben."""
    global _CONFIGURED

    logger = logging.getLogger("kvr")
    if _CONFIGURED:
        return logger

    handlers: list[logging.Handler] = [
        RichHandler(rich_tracebacks=True, show_path=False, markup=True)
    ]

    if logfile:
        Path(logfile).parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(logfile, encoding="utf-8")
        file_handler.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)-8s %(name)s: %(message)s")
        )
        handlers.append(file_handler)

    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(message)s",
        datefmt="[%X]",
        handlers=handlers,
    )

    _CONFIGURED = True
    return logger
