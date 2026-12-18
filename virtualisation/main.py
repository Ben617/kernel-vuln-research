"""Orchestrator + CLI fuer die VM-gestuetzte kvr-Ausfuehrung.

Ablauf (demo-first):

    erkennen -> Backend waehlen -> VM provisionieren/starten -> auf SSH warten
    -> kvr in den Gast kopieren -> `kvr fuzz/triage/report` ausfuehren
    -> crashes/ + reports/ zurueckholen -> VM entfernen -> Report anzeigen

Aufruf::

    python -m virtualisation.main --detect-only
    python -m virtualisation.main --image disk.vdi --dry-run
    python -m virtualisation.main --backend virtualbox --image disk.vdi --os demo

``--detect-only`` und ``--dry-run`` laufen ohne echte VM: Ersteres zeigt die
Erkennung auf diesem Host, Letzteres druckt den vollstaendigen Kommandoplan.
"""

from __future__ import annotations

import argparse
import os
import shlex
from dataclasses import dataclass
from pathlib import Path

from virtualisation import cloudinit, ssh
from virtualisation.backends import get_backend
from virtualisation.backends.kvm import KvmBackend
from virtualisation.base import (
    Backend,
    CmdResult,
    GuestConfig,
    RecordingRunner,
    Runner,
    ToolPipeline,
    subprocess_runner,
)
from virtualisation.detect import Capability, detect_all, pick_backend

TARBALL = "kvr.tar.gz"


# -- Remote-Kommandos (reine Funktionen, testbar) --------------------------
def tar_argv(project_root: str, out: str = TARBALL) -> list[str]:
    """Host-seitig ein Tarball des Projekts bauen (Laufzeit-/VCS-Daten raus)."""
    return [
        "tar", "czf", out,
        "--exclude=.git", "--exclude=.venv", "--exclude=workdir",
        "--exclude=corpus", "--exclude=crashes", "--exclude=reports",
        "-C", project_root, ".",
    ]


def remote_setup_script(pipeline: ToolPipeline) -> str:
    """Shell-Kommando, das kvr im Gast installiert und ausfuehrt."""
    d = shlex.quote(pipeline.remote_dir)
    cov = " --coverage" if pipeline.coverage else ""
    fuzz = (
        f"./.venv/bin/kvr fuzz --os {shlex.quote(pipeline.os_name)} "
        f"--iterations {int(pipeline.iterations)}{cov}"
    )
    return (
        "set -e; "
        f"mkdir -p {d}; cd {d}; "
        f"tar xzf {d}/{TARBALL} -C {d}; "
        "python3 -m venv .venv; "
        "./.venv/bin/pip install -e . >/dev/null; "
        f"{fuzz}; "
        "./.venv/bin/kvr triage || true; "
        'CID=$(ls crashes/*.json 2>/dev/null | head -1); '
        '[ -n "$CID" ] && ./.venv/bin/kvr report --crash "$CID" || true'
    )


@dataclass
class OrchestrationResult:
    backend: str
    steps: list[CmdResult]
    results_dir: str
    ok: bool


def orchestrate(
    backend: Backend,
    guest: GuestConfig,
    pipeline: ToolPipeline,
    runner: Runner,
    project_root: str,
    results_dir: str,
    keep: bool = False,
    pubkey_path: str | None = None,
    dry_run: bool = False,
) -> OrchestrationResult:
    """Die komplette Kette fahren. Bricht bei erstem Fehler ab (ausser destroy)."""
    steps: list[CmdResult] = []

    def record(res: CmdResult) -> bool:
        steps.append(res)
        return res.ok

    # 0) cloud-init-Seed bauen (user-data/meta-data -> seed.iso) und am Gast
    #    hinterlegen. Im Dry-Run werden keine Dateien geschrieben, nur der Plan.
    seed_iso = str(Path(results_dir) / "seed.iso")
    ud_path = str(Path(results_dir) / "user-data")
    md_path = str(Path(results_dir) / "meta-data")
    pubkey = cloudinit.read_pubkey(pubkey_path)
    if not dry_run:
        ud_path, md_path = cloudinit.write_seed_files(
            results_dir, guest.ssh_user, pubkey, guest.name
        )
    if not record(runner(cloudinit.genisoimage_argv(ud_path, md_path, seed_iso))):
        return OrchestrationResult(backend.name, steps, results_dir, ok=False)
    guest.seed_iso = seed_iso

    # 1) VM anlegen + starten.
    steps += backend.provision(guest)
    if steps and not steps[-1].ok:
        return OrchestrationResult(backend.name, steps, results_dir, ok=False)
    steps += backend.start(guest)
    if steps and not steps[-1].ok:
        return OrchestrationResult(backend.name, steps, results_dir, ok=False)

    # 2) Auf SSH warten.
    if not ssh.wait_for_ssh(guest, runner):
        steps.append(CmdResult(["<wait_for_ssh>"], 1, "", "Gast nicht per SSH erreichbar"))
        if not keep:
            steps += backend.destroy(guest)
        return OrchestrationResult(backend.name, steps, results_dir, ok=False)

    # 3) kvr in den Gast kopieren.
    if not record(runner(tar_argv(project_root))):
        return OrchestrationResult(backend.name, steps, results_dir, ok=False)
    record(ssh.run_in_guest(guest, runner, f"mkdir -p {shlex.quote(pipeline.remote_dir)}"))
    record(ssh.copy_in(guest, runner, TARBALL, f"{pipeline.remote_dir}/{TARBALL}"))

    # 4) Installieren + fuzzen + triagieren + Report.
    ok_run = record(ssh.run_in_guest(guest, runner, remote_setup_script(pipeline)))

    # 5) Ergebnisse zurueckholen (auch bei Fehlschlag versuchen).
    if not dry_run:
        Path(results_dir).mkdir(parents=True, exist_ok=True)
    for sub in ("crashes", "reports"):
        record(ssh.copy_out(guest, runner, f"{pipeline.remote_dir}/{sub}", results_dir))

    # 6) VM entfernen.
    if not keep:
        steps += backend.destroy(guest)

    return OrchestrationResult(backend.name, steps, results_dir, ok=ok_run)


# -- CLI -------------------------------------------------------------------
def _print_detection(caps: dict[str, Capability], chosen: str | None) -> None:
    print("Erkannte Virtualisierungs-Backends:")
    for name in ("kvm", "virtualbox", "vmware", "vsphere"):
        c = caps[name]
        mark = "✓" if c.available else "✗"
        acc = " [beschleunigt]" if c.accelerated else ""
        print(f"  {mark} {name:<11}{acc:<14} {c.details}")
    print(f"\nAuto-Auswahl: {chosen or 'KEINES verfuegbar'}")


def _print_plan(result: OrchestrationResult) -> None:
    print(f"Backend: {result.backend}")
    print("Geplante/ausgefuehrte Kommandos:")
    for step in result.steps:
        print(f"  $ {ssh.join(step.argv)}")
    print(f"\nErgebnis-Verzeichnis: {result.results_dir}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="virtualisation",
        description="kvr in einer isolierten VM ausfuehren (nur autorisierte Ziele!).",
    )
    p.add_argument("--backend", default="auto",
                   choices=["auto", "kvm", "virtualbox", "vmware", "vsphere"])
    p.add_argument("--image", help="Basis-Image/Vorlage/.vmx (je nach Backend).")
    p.add_argument("--name", default="kvr-fuzz")
    p.add_argument("--cpus", type=int, default=2)
    p.add_argument("--memory", type=int, default=2048, help="RAM in MB.")
    p.add_argument("--os", dest="os_name", default="demo",
                   choices=["demo", "linux", "windows"])
    p.add_argument("--iterations", type=int, default=20000)
    p.add_argument("--no-coverage", action="store_true", help="KCOV-Feedback aus.")
    p.add_argument("--ssh-port", type=int, default=2222)
    p.add_argument("--ssh-user", default="kvr")
    p.add_argument("--ssh-key", default=None,
                   help="Privater SSH-Key (Default: ~/.ssh/id_ed25519, falls vorhanden).")
    p.add_argument("--ssh-pubkey", default=None,
                   help="Public-Key fuer cloud-init (Default: <ssh-key>.pub).")
    p.add_argument("--remote-dir", default="/opt/kvr")
    p.add_argument("--results", default="vm-results", help="Host-Verzeichnis fuer Ergebnisse.")
    p.add_argument("--project-root", default=".", help="Projektwurzel (Quelle von kvr).")
    p.add_argument("--keep", action="store_true", help="VM nach dem Lauf nicht entfernen.")
    p.add_argument("--detect-only", action="store_true", help="Nur Erkennung zeigen.")
    p.add_argument("--dry-run", action="store_true", help="Kommandoplan zeigen, nichts ausfuehren.")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    caps = detect_all()
    if args.detect_only:
        _print_detection(caps, pick_backend(caps))
        return 0

    backend_name = pick_backend(caps) if args.backend == "auto" else args.backend
    if backend_name is None:
        print("Kein Virtualisierungs-Backend verfuegbar. --detect-only zeigt Details.")
        return 2
    if args.backend == "auto":
        print(f"Auto-Auswahl: {backend_name}")

    if not args.image:
        if args.dry_run:
            args.image = "<IMAGE>"
        else:
            print("Fehler: --image ist erforderlich (ausser bei --dry-run/--detect-only).")
            return 2

    runner: Runner = RecordingRunner() if args.dry_run else subprocess_runner
    backend = get_backend(backend_name, runner=runner)
    # KVM: Beschleunigung aus der Erkennung uebernehmen.
    if isinstance(backend, KvmBackend):
        backend.accelerated = caps["kvm"].accelerated

    # SSH-Key: --ssh-key, sonst der vorhandene ~/.ssh/id_ed25519.
    default_priv = os.path.expanduser("~/.ssh/id_ed25519")
    ssh_key = args.ssh_key or (default_priv if os.path.isfile(default_priv) else None)
    pubkey_path = args.ssh_pubkey or (f"{ssh_key}.pub" if ssh_key else None)

    guest = GuestConfig(
        image=args.image, name=args.name, cpus=args.cpus, memory_mb=args.memory,
        ssh_port=args.ssh_port, ssh_user=args.ssh_user, ssh_key=ssh_key,
    )
    pipeline = ToolPipeline(
        os_name=args.os_name, iterations=args.iterations,
        coverage=not args.no_coverage, remote_dir=args.remote_dir,
    )

    result = orchestrate(
        backend, guest, pipeline, runner,
        project_root=args.project_root, results_dir=args.results, keep=args.keep,
        pubkey_path=pubkey_path, dry_run=args.dry_run,
    )

    if args.dry_run:
        print("[DRY-RUN] Es wurde nichts ausgefuehrt.\n")
    _print_plan(result)
    if not args.dry_run:
        print("\nLauf erfolgreich." if result.ok else "\nLauf mit Fehlern (siehe oben).")
    return 0 if result.ok or args.dry_run else 1


if __name__ == "__main__":
    raise SystemExit(main())
