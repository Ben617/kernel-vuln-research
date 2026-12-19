"""Gemeinsame Bausteine der VM-Backends: Datentypen, Runner, Backend-Basis.

Entwurfsziel ist Testbarkeit ohne echte VM: Jede Backend-Aktion baut zuerst eine
Kommandozeile (reine Funktion ``*_argv``) und fuehrt sie dann ueber einen
``Runner`` aus. In Tests wird ein Fake-Runner injiziert, der die Kommandozeilen
nur aufzeichnet, statt sie auszufuehren.
"""

from __future__ import annotations

import abc
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass


@dataclass
class CmdResult:
    """Ergebnis einer ausgefuehrten Kommandozeile."""

    argv: list[str]
    returncode: int
    stdout: str = ""
    stderr: str = ""

    @property
    def ok(self) -> bool:
        return self.returncode == 0


# Ein Runner fuehrt eine Kommandozeile aus und liefert ihr Ergebnis.
Runner = Callable[[Sequence[str]], CmdResult]


def subprocess_runner(argv: Sequence[str]) -> CmdResult:
    """Standard-Runner: fuehrt die Kommandozeile via ``subprocess`` aus."""
    proc = subprocess.run(list(argv), capture_output=True, text=True, check=False)
    return CmdResult(list(argv), proc.returncode, proc.stdout, proc.stderr)


class RecordingRunner:
    """Test-/Dry-Run-Runner: zeichnet Kommandozeilen auf, fuehrt nichts aus.

    Liefert standardmaessig Erfolg (returncode 0). Ueber ``responses`` lassen
    sich fuer einzelne Programme (argv[0]) feste Ergebnisse hinterlegen.
    """

    def __init__(
        self,
        responses: dict[str, CmdResult] | None = None,
        default_stdout: str = "",
    ) -> None:
        self.calls: list[list[str]] = []
        self.responses = responses or {}
        self.default_stdout = default_stdout

    def __call__(self, argv: Sequence[str]) -> CmdResult:
        argv = list(argv)
        self.calls.append(argv)
        prog = argv[0] if argv else ""
        if prog in self.responses:
            r = self.responses[prog]
            return CmdResult(argv, r.returncode, r.stdout, r.stderr)
        return CmdResult(argv, 0, self.default_stdout, "")


@dataclass
class GuestConfig:
    """Beschreibung des zu startenden Gasts."""

    image: str                      # Pfad/URL des Basis-Images bzw. der Vorlage
    name: str = "kvr-fuzz"
    cpus: int = 2
    memory_mb: int = 2048
    # SSH-Zugang zum laufenden Gast (bei NAT per Portweiterleitung auf localhost).
    ssh_host: str = "127.0.0.1"
    ssh_port: int = 2222
    ssh_user: str = "kvr"
    ssh_key: str | None = None      # privater Schluessel fuer passwortloses SSH
    # cloud-init-Seed-ISO (von der Provisionierung gesetzt), falls genutzt.
    seed_iso: str | None = None
    # Pro-Lauf-Arbeitskopie des Basis-Images (von der Provisionierung gesetzt).
    # Ist sie gesetzt, bootet die VM diesen Klon statt des Basis-Images, sodass
    # wiederholte Laeufe das Basis-Image nicht veraendern (cloud-init laeuft
    # dann jedes Mal frisch). None = Basis-Image direkt anhaengen (alt).
    work_disk: str | None = None
    # Host-Pfad, in den die serielle Konsole des Gasts geschrieben wird. Dient
    # dazu, Kernel-Crashes (KASAN/Oops/Panic) auch dann zu bergen, wenn der Bug
    # die VM toetet, bevor kvr im Gast den Crash speichern konnte. None = aus.
    serial_log: str | None = None
    # Gast-Betriebssystem (demo | linux | windows). Das Backend waehlt danach
    # passende Geraete: Windows braucht SATA/AHCI + e1000 (in-box), Linux virtio.
    os_name: str = "demo"


@dataclass
class ToolPipeline:
    """Was im Gast ausgefuehrt wird (Default: Demo-Lauf)."""

    os_name: str = "demo"           # demo | linux | windows
    iterations: int = 20000
    coverage: bool = True
    # Zielverzeichnis im Gast: im Home des ssh_user (``/opt`` gehoert root, der
    # unprivilegierte Gast-Nutzer kann dort nicht ``mkdir``).
    remote_dir: str = "/home/kvr/kvr"


class Backend(abc.ABC):
    """Basis fuer alle VM-Backends.

    Konkrete Backends implementieren ``provision``/``start``/``destroy`` und
    bauen ihre Kommandozeilen ueber statische ``*_argv``-Funktionen, damit sie
    ohne echte VM geprueft werden koennen.
    """

    name: str = "generic"

    def __init__(self, runner: Runner = subprocess_runner) -> None:
        self.runner = runner

    @abc.abstractmethod
    def provision(self, guest: GuestConfig) -> list[CmdResult]:
        """VM anlegen/konfigurieren (noch nicht starten)."""

    @abc.abstractmethod
    def start(self, guest: GuestConfig) -> list[CmdResult]:
        """VM starten (headless)."""

    @abc.abstractmethod
    def destroy(self, guest: GuestConfig) -> list[CmdResult]:
        """VM stoppen und entfernen."""

    def snapshot(self, guest: GuestConfig, name: str) -> list[CmdResult]:
        """Snapshot anlegen. Backends ohne Unterstuetzung: No-op."""
        return []

    def restore(self, guest: GuestConfig, name: str) -> list[CmdResult]:
        """Auf einen Snapshot zuruecksetzen. Backends ohne Unterstuetzung: No-op."""
        return []

    def power_off(self, guest: GuestConfig) -> list[CmdResult]:
        """VM hart ausschalten (ohne sie zu entfernen). Default: No-op.

        Fuer die Restore-Schleife noetig: viele Hypervisoren setzen einen
        Snapshot nur bei ausgeschalteter VM zurueck.
        """
        return []

    # -- Hilfen ------------------------------------------------------------
    def _run_all(self, argvs: Sequence[Sequence[str]]) -> list[CmdResult]:
        """Mehrere Kommandozeilen der Reihe nach ausfuehren; bei Fehler stoppen."""
        results: list[CmdResult] = []
        for argv in argvs:
            res = self.runner(argv)
            results.append(res)
            if not res.ok:
                break
        return results
