"""Windows-Provisionierung fuer den Orchestrator (``--os windows``).

Gegenstueck zu den Linux-Skript-Buildern in ``main.py``: unter Windows gibt es
kein ``sudo``/``apt``/``cloud-init``, und die Gast-Kommandos laufen in
**PowerShell** (die unbeaufsichtigte Installation setzt die OpenSSH-Default-Shell
auf PowerShell, s. ``scripts/autounattend-win10.xml``). Deshalb erzeugt dieses
Modul PowerShell- statt Bash-Zeilen.

Alles sind reine Textfunktionen (keine echte VM noetig) – wie die Linux-Seite
ueber ``RecordingRunner`` pruefbar. Pfade werden mit Vorwaertsschraegstrichen
geschrieben; PowerShell akzeptiert sie.
"""

from __future__ import annotations

from virtualisation.base import ToolPipeline

TARBALL = "kvr.tar.gz"

# Standard-Zielverzeichnis im Gast (Home des OpenSSH-Nutzers ``kvr``).
DEFAULT_REMOTE_DIR = "C:/Users/kvr/kvr"


def is_windows(pipeline: ToolPipeline) -> bool:
    return pipeline.os_name == "windows"


def _ps(cmd: str) -> str:
    """Eine PowerShell-Zeile mit strengem Fehlerabbruch versehen."""
    return f"$ErrorActionPreference='Stop'; {cmd}"


def mkdir_cmd(remote_dir: str) -> str:
    """Zielverzeichnis im Gast anlegen (idempotent)."""
    return _ps(f"New-Item -ItemType Directory -Force -Path '{remote_dir}' | Out-Null")


def install_script(pipeline: ToolPipeline) -> str:
    """kvr im Gast entpacken und in ein venv installieren (einmalig).

    ``tar`` ist seit Windows 10 1803 eingebaut; ``python`` kommt aus der
    unbeaufsichtigten Installation.
    """
    d = pipeline.remote_dir
    return _ps(
        f"cd '{d}'; "
        f"tar -xzf '{TARBALL}'; "
        "python -m venv .venv; "
        "& './.venv/Scripts/python.exe' -m pip install -e . | Out-Null"
    )


def fuzz_script(pipeline: ToolPipeline) -> str:
    """Nur die Fuzzing-Schleife (setzt einen vorhandenen Korpus fort)."""
    d = pipeline.remote_dir
    cov = " --coverage" if pipeline.coverage else ""
    return _ps(
        f"cd '{d}'; "
        f"& './.venv/Scripts/kvr.exe' fuzz --os windows "
        f"--iterations {int(pipeline.iterations)}{cov}"
    )


def triage_script(pipeline: ToolPipeline) -> str:
    """Gesammelte Crashes triagieren und einen Report erzeugen.

    PowerShell 5.1 kennt kein ``||``/``&&`` – daher mit ``if``/SilentlyContinue.
    """
    d = pipeline.remote_dir
    return _ps(
        f"cd '{d}'; "
        "& './.venv/Scripts/kvr.exe' triage; "
        "$c = Get-ChildItem crashes/*.json -ErrorAction SilentlyContinue "
        "| Select-Object -First 1; "
        "if ($c) { & './.venv/Scripts/kvr.exe' report --crash $c.FullName }"
    )


def setup_script(pipeline: ToolPipeline) -> str:
    """Installieren + fuzzen + triagieren in einem (einfacher Lauf ohne Restore)."""
    return (
        f"{install_script(pipeline)}; "
        f"{fuzz_script(pipeline)}; "
        f"{triage_script(pipeline)}"
    )


def driver_remote_path(driver_script: str) -> str:
    """Zielpfad im Gast fuer ein hochgeladenes Treiber-Setup-Skript (.ps1)."""
    from pathlib import PurePath

    return f"C:/Users/kvr/{PurePath(driver_script).name}"


def driver_setup_cmd(remote_path: str, verifier: bool = False) -> str:
    """Hochgeladenes Treiber-Setup-Skript im Gast ausfuehren (PowerShell).

    ``Set-ExecutionPolicy -Scope Process Bypass``: die per scp hochgeladene .ps1
    liefe sonst gegen die Standard-ExecutionPolicy (Restricted/RemoteSigned) -
    "running scripts is disabled on this system". Prozess-Scope braucht kein
    Admin, ist nicht persistent, und das Skript laeuft in DIESER Session, sodass
    seine Fehler (throw / ErrorActionPreference=Stop) als Exit != 0 durchschlagen
    und der Orchestrator einen Fehlschlag erkennt.

    ``verifier=True`` haengt ``-Verifier`` an: das Setup-Skript schaltet dann
    Driver Verifier /standard scharf und setzt HEVD auf Auto-Start (laedt nach
    dem Reboot unter Verifier). Den Reboot loest der Orchestrator aus.
    """
    arg = " -Verifier" if verifier else ""
    return _ps(
        "Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force; "
        f"& '{remote_path}'{arg}"
    )


def reboot_cmd() -> str:
    """Gast per PowerShell neu starten (SSH bricht dabei ab -> danach rewait).

    Fuer den Driver-Verifier-Pfad: Verifier /standard armt erst nach einem Boot.
    """
    return _ps("Restart-Computer -Force")
