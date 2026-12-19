"""SSH-/scp-Kommandobauer – backend-unabhaengig.

Sobald ein Gast per SSH erreichbar ist (bei NAT ueber eine Portweiterleitung auf
``localhost``), nutzen alle Backends dieselben Operationen: Kommando im Gast
ausfuehren, Datei hinein- bzw. herauskopieren. Die Funktionen bauen nur die
Kommandozeilen (rein, testbar); ausgefuehrt werden sie ueber einen ``Runner``.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence

from virtualisation.base import CmdResult, GuestConfig, Runner

# Gemeinsame SSH-Optionen: keine Host-Key-Abfrage (Wegwerf-VM, wechselnde Keys).
# ServerAlive*: Ein Kernel-Ziel wie HEVD toetet beim Treffer die ganze VM
# (Bugcheck + Reboot). Die SSH-Sitzung des gerade laufenden Fuzz-Kommandos bleibt
# dann "tot, aber offen" -> ohne Keepalive wuerde der Client ewig warten. Mit
# 15s * 4 bricht ein totes Kommando nach ~60s ab, der Orchestrator kommt zum
# Bergen des Minidumps. Bei lebender VM beantwortet sshd die Keepalives, ein
# langer (stiller) Fuzz-Lauf wird also NICHT faelschlich getrennt.
_SSH_OPTS = [
    "-o", "StrictHostKeyChecking=no",
    "-o", "UserKnownHostsFile=/dev/null",
    "-o", "ConnectTimeout=5",
    "-o", "ServerAliveInterval=15",
    "-o", "ServerAliveCountMax=4",
]


def ssh_argv(guest: GuestConfig, remote_cmd: str) -> list[str]:
    """``ssh``-Kommandozeile, die ``remote_cmd`` im Gast ausfuehrt."""
    argv = ["ssh", *_SSH_OPTS, "-p", str(guest.ssh_port)]
    if guest.ssh_key:
        argv += ["-i", guest.ssh_key]
    argv += [f"{guest.ssh_user}@{guest.ssh_host}", remote_cmd]
    return argv


def scp_in_argv(
    guest: GuestConfig, local: str, remote: str, recursive: bool = False
) -> list[str]:
    """``scp``-Kommandozeile Host -> Gast (``recursive`` fuer Verzeichnisse)."""
    argv = ["scp", *_SSH_OPTS]
    if recursive:
        argv.append("-r")
    argv += ["-P", str(guest.ssh_port)]
    if guest.ssh_key:
        argv += ["-i", guest.ssh_key]
    argv += [local, f"{guest.ssh_user}@{guest.ssh_host}:{remote}"]
    return argv


def scp_out_argv(guest: GuestConfig, remote: str, local: str) -> list[str]:
    """``scp``-Kommandozeile Gast -> Host (rekursiv, fuer Verzeichnisse)."""
    argv = ["scp", *_SSH_OPTS, "-r", "-P", str(guest.ssh_port)]
    if guest.ssh_key:
        argv += ["-i", guest.ssh_key]
    argv += [f"{guest.ssh_user}@{guest.ssh_host}:{remote}", local]
    return argv


def wait_for_ssh(
    guest: GuestConfig,
    runner: Runner,
    attempts: int | None = None,
    probe: str | None = None,
    delay: float = 5.0,
    sleep: Callable[[float], None] = time.sleep,
) -> bool:
    """Wiederholt ``ssh ... true`` versuchen, bis der Gast antwortet.

    Liefert True beim ersten Erfolg, sonst False nach ``attempts`` Versuchen.
    Zwischen den Versuchen wird ``delay`` Sekunden gewartet – wichtig, weil SSH
    bei "connection refused" (frueher Boot) sofort zurueckkehrt, sonst waeren
    alle Versuche in Sekunden verbraucht. Erst-Boots (cloud-init erzeugt
    Host-Keys/Nutzer, installiert Pakete) brauchen gut eine Minute, daher ein
    grosszuegiges Budget. ``sleep`` ist injizierbar, damit Tests ohne Zeitverzug
    laufen (``sleep=lambda _: None``).

    ``attempts=None`` waehlt das Budget nach Gast-OS: Windows-Klone brauchen beim
    ersten Boot spuerbar laenger (Plug-and-Play fuer die frischen virtuellen
    Geraete) als ein Linux-cloud-init-Boot, daher ein deutlich groesseres Budget.

    ``probe=None`` waehlt das Test-Kommando nach Gast-OS. Unter Windows ist die
    OpenSSH-Default-Shell PowerShell, in der ``true`` KEIN Befehl ist (Exit 1) –
    die Probe wuerde dann dauerhaft scheitern, obwohl SSH laengst verbindet.
    ``exit 0`` liefert in bash wie in PowerShell Exit 0.
    """
    if attempts is None:
        attempts = 150 if guest.os_name == "windows" else 48
    if probe is None:
        probe = "exit 0" if guest.os_name == "windows" else "true"
    for i in range(max(1, attempts)):
        if runner(ssh_argv(guest, probe)).ok:
            return True
        if i < attempts - 1:
            sleep(delay)
    return False


def run_in_guest(guest: GuestConfig, runner: Runner, remote_cmd: str) -> CmdResult:
    """Ein Kommando im Gast ausfuehren."""
    return runner(ssh_argv(guest, remote_cmd))


def copy_in(
    guest: GuestConfig, runner: Runner, local: str, remote: str, recursive: bool = False
) -> CmdResult:
    return runner(scp_in_argv(guest, local, remote, recursive=recursive))


def copy_out(guest: GuestConfig, runner: Runner, remote: str, local: str) -> CmdResult:
    return runner(scp_out_argv(guest, remote, local))


def join(argv: Sequence[str]) -> str:
    """Kommandozeile fuer Logausgaben lesbar zusammenfuegen."""
    return " ".join(argv)
