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
import json
import os
import shlex
import shutil
import time
import uuid
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, replace
from pathlib import Path

from virtualisation import cloudinit, ssh, winprov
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
    """Host-seitig ein Tarball des Projekts bauen (Laufzeit-/VCS-Daten raus).

    ``iso/`` und ``vm-results/`` (grosse Images, Lauf-Artefakte) sowie das
    Tarball selbst MUESSEN raus: sonst packt tar das gerade laufende VM-Image
    mit ein (mehrere GB, aendert sich beim Lesen -> tar-Exit 1).
    """
    return [
        "tar", "czf", out,
        "--exclude=.git", "--exclude=.venv", "--exclude=workdir",
        "--exclude=corpus", "--exclude=crashes", "--exclude=reports",
        "--exclude=iso", "--exclude=vm-results", f"--exclude={out}",
        "--exclude=*.qcow2", "--exclude=*.vmdk", "--exclude=*.iso",
        "-C", project_root, ".",
    ]


def _sudo_prefix(pipeline: ToolPipeline) -> str:
    # Echtes Linux-Fuzzing (``--os linux``) braucht root (``/dev/kmsg``, KCOV);
    # Demo nicht, Windows kennt kein sudo (Elevation ueber das Admin-Konto).
    return "sudo " if pipeline.os_name == "linux" else ""


def _kernel_version_from_debs(kernel_debs: list[str] | None) -> str | None:
    """Kernel-Release (uname -r) aus dem ``linux-image``-.deb-Dateinamen ziehen.

    ``linux-image-6.6.0_6.6.0-2_amd64.deb`` -> ``6.6.0``. Das ``-dbg``-Paket
    wird ausgelassen. Ergebnis dient dazu, GRUB gezielt auf diesen Kernel zu
    setzen (s. ``_grub_default_cmd``).
    """
    if not kernel_debs:
        return None
    for deb in kernel_debs:
        name = Path(deb).name
        if name.startswith("linux-image-") and "-dbg" not in name:
            return name[len("linux-image-"):].split("_", 1)[0]
    return None


def _grub_default_cmd(kver: str) -> str:
    """GRUB so einstellen, dass der gerade installierte EIGENE Kernel bootet.

    Noetig, weil ein Cloud-Image oft einen HOEHEREN Standardkernel mitbringt
    (z.B. Debian 13 -> 6.12), den GRUB sonst als Default waehlt -> der selbst
    gebaute KASAN/KCOV-Kernel wuerde installiert, aber nie gebootet. Mit
    abgeschalteten Submenues liegen alle Kernel-Eintraege flach, sodass der
    passende per Titel (enthaelt die Version) als 'saved default' gesetzt
    werden kann.
    """
    v = shlex.quote(kver)
    return (
        "sudo sed -i '/^GRUB_DISABLE_SUBMENU=/d;/^GRUB_DEFAULT=/d' "
        "/etc/default/grub; "
        "printf 'GRUB_DISABLE_SUBMENU=true\\nGRUB_DEFAULT=saved\\n' "
        "| sudo tee -a /etc/default/grub >/dev/null; "
        # Kernel-Meldungen (KASAN/Oops) zusaetzlich auf die serielle Konsole
        # schicken, damit der Host sie bei einem VM-Tod noch einsammeln kann.
        "grep -q console=ttyS0 /etc/default/grub || sudo sed -i "
        "'s/^GRUB_CMDLINE_LINUX=\"\\(.*\\)\"/GRUB_CMDLINE_LINUX=\"\\1 "
        "console=ttyS0,115200\"/' /etc/default/grub; "
        "sudo update-grub >/dev/null 2>&1; "
        "ENTRY=$(sed -n \"s/^menuentry '\\([^']*\\)'.*/\\1/p\" "
        f"/boot/grub/grub.cfg | grep -m1 -F {v}); "
        'test -n "$ENTRY" && sudo grub-set-default "$ENTRY"'
    )


def remote_install_script(pipeline: ToolPipeline) -> str:
    """kvr im Gast entpacken und installieren (einmalig, vor dem Fuzzing)."""
    if winprov.is_windows(pipeline):
        return winprov.install_script(pipeline)
    d = shlex.quote(pipeline.remote_dir)
    return (
        "set -e; "
        # Warten, bis cloud-init Pakete + Treiber-Setup abgeschlossen hat.
        "(command -v cloud-init >/dev/null && sudo cloud-init status --wait) || true; "
        f"mkdir -p {d}; cd {d}; "
        f"tar xzf {d}/{TARBALL} -C {d}; "
        # Debian-Cloud-Images bringen oft kein python3-venv mit (ensurepip
        # fehlt) -> sonst scheitert 'python3 -m venv' und kvr wird nie
        # installiert. Best-effort nachziehen.
        "sudo apt-get install -y python3-venv >/dev/null 2>&1 || true; "
        "python3 -m venv .venv; "
        "./.venv/bin/pip install -e . >/dev/null"
    )


def remote_fuzz_script(pipeline: ToolPipeline) -> str:
    """Nur die Fuzzing-Schleife (laedt einen vorhandenen Korpus und setzt fort)."""
    if winprov.is_windows(pipeline):
        return winprov.fuzz_script(pipeline)
    d = shlex.quote(pipeline.remote_dir)
    cov = " --coverage" if pipeline.coverage else ""
    return (
        f"set -e; cd {d}; "
        f"{_sudo_prefix(pipeline)}./.venv/bin/kvr fuzz "
        f"--os {shlex.quote(pipeline.os_name)} "
        f"--iterations {int(pipeline.iterations)}{cov}"
    )


def remote_triage_script(pipeline: ToolPipeline) -> str:
    """Gesammelte Crashes triagieren und einen Report erzeugen."""
    if winprov.is_windows(pipeline):
        return winprov.triage_script(pipeline)
    d = shlex.quote(pipeline.remote_dir)
    sudo = _sudo_prefix(pipeline)
    return (
        f"cd {d}; {sudo}./.venv/bin/kvr triage || true; "
        'CID=$(ls crashes/*.json 2>/dev/null | head -1); '
        f'[ -n "$CID" ] && {sudo}./.venv/bin/kvr report --crash "$CID" || true'
    )


def remote_setup_script(pipeline: ToolPipeline) -> str:
    """Komplette Kette in einem Kommando: installieren + fuzzen + triagieren.

    Fuer den einfachen Lauf ohne Restore-Schleife. Die Restore-Schleife nutzt
    stattdessen ``remote_install_script`` / ``remote_fuzz_script`` /
    ``remote_triage_script`` einzeln.
    """
    return (
        f"{remote_install_script(pipeline)}; "
        f"{remote_fuzz_script(pipeline)}; "
        f"{remote_triage_script(pipeline)}"
    )


@dataclass
class OrchestrationResult:
    backend: str
    steps: list[CmdResult]
    results_dir: str
    ok: bool
    # Anzahl der aus dem seriellen Konsolen-Log geborgenen Crashes (Faelle, in
    # denen der Bug die VM toetete, bevor kvr im Gast speichern konnte).
    serial_crashes: int = 0


def _harvest_serial_crashes(guest: GuestConfig, pipeline: ToolPipeline,
                            results_dir: str) -> int:
    """Serielles Konsolen-Log auf Kernel-Crashes pruefen und als Crash sichern.

    Faengt die Faelle ab, in denen der Bug die VM toetet (SSH bricht ab), bevor
    kvr im Gast den Crash schreiben konnte: Der KASAN-/Oops-Report steht dann
    nur auf der seriellen Konsole, die hier (Host-Datei ``guest.serial_log``)
    ausgewertet wird. Der erzeugte ``<id>.json`` liegt in ``results_dir/crashes``
    und ist mit ``kvr triage``/``kvr report`` auswertbar (Report unter
    ``artifacts.kmsg``). Gibt die Anzahl geborgener Crashes zurueck.
    """
    if not guest.serial_log:
        return 0
    try:
        text = Path(guest.serial_log).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return 0
    # Lazy, damit virtualisation nicht hart von kvr abhaengt. Windows-Bugchecks
    # (BSOD auf COM1) haben andere Signaturen als Linux-Oops/KASAN.
    if winprov.is_windows(pipeline):
        from kvr.targets.windows import extract_bugchecks
        reports = extract_bugchecks(text)
    else:
        from kvr.targets.linux import extract_crash_reports
        reports = extract_crash_reports(text)
    if not reports:
        return 0
    crashes_dir = Path(results_dir) / "crashes"
    crashes_dir.mkdir(parents=True, exist_ok=True)
    for snippet in reports:
        cid = uuid.uuid4().hex[:12]
        meta = {
            "id": cid,
            "target": f"Serial-Konsole ({pipeline.os_name})",
            "os": pipeline.os_name,
            "timed_out": False,
            "output": snippet,
            "artifacts": {
                "source": "serial-console",
                "kmsg": snippet,
                "serial_log": str(guest.serial_log),
            },
            "input_size": 0,
        }
        (crashes_dir / f"{cid}.json").write_text(
            json.dumps(meta, indent=2), encoding="utf-8"
        )
    return len(reports)


def _harvest_minidumps(pipeline: ToolPipeline, results_dir: str) -> int:
    """Aus dem Gast geholte Windows-Minidumps als Crashes sichern (Bugcheck).

    Gegenstueck zu ``_harvest_serial_crashes`` fuer den Windows-Pfad: ein echter
    HEVD-Bug loest einen Bugcheck aus, der die VM neu startet, bevor kvr im Gast
    speichern kann. Der Orchestrator holt ``C:\\Windows\\Minidump`` vor dem
    Entfernen der VM nach ``results_dir/minidumps`` (s. Schritt 5); hier wird je
    ``*.dmp`` ein Crash-Datensatz geschrieben (die eigentliche Dump-Analyse
    braucht WinDbg und bleibt dem Nutzer ueberlassen – der Pfad steht im
    Artefakt). Gibt die Anzahl geborgener Dumps zurueck.
    """
    if not winprov.is_windows(pipeline):
        return 0
    dump_dir = Path(results_dir) / "minidumps"
    dumps = sorted(dump_dir.glob("*.dmp")) if dump_dir.is_dir() else []
    if not dumps:
        return 0
    crashes_dir = Path(results_dir) / "crashes"
    crashes_dir.mkdir(parents=True, exist_ok=True)
    for dump in dumps:
        cid = uuid.uuid4().hex[:12]
        meta = {
            "id": cid,
            "target": "Minidump (windows)",
            "os": "windows",
            "timed_out": False,
            "output": f"Bugcheck – Minidump {dump.name}",
            "artifacts": {
                "source": "minidump",
                "minidump": str(dump),
            },
            "input_size": 0,
        }
        (crashes_dir / f"{cid}.json").write_text(
            json.dumps(meta, indent=2), encoding="utf-8"
        )
    return len(dumps)


def _run_restore_loop(
    backend: Backend,
    guest: GuestConfig,
    runner: Runner,
    pipeline: ToolPipeline,
    results_dir: str,
    rounds: int,
    ssh_sleep: Callable[[float], None],
    steps: list[CmdResult],
    record: Callable[[CmdResult], bool],
) -> bool:
    """Fuzzen -> nach einem Crash die VM auf ``pre-fuzz`` zuruecksetzen -> weiter.

    Pro Runde laeuft eine Fuzzing-Schleife; danach werden Crashes und Korpus
    herausgeholt (damit der Fortschritt den Restore ueberlebt). Ist noch eine
    Runde offen, wird die VM ausgeschaltet, auf den Snapshot zurueckgesetzt,
    neu gestartet und der gesammelte Korpus erneut eingespielt – so startet
    jede Runde aus einem sauberen Kernelzustand, aber mit gewachsenem Korpus.
    """
    corpus_local = str(Path(results_dir) / "corpus")
    ok = True
    for rnd in range(rounds):
        ok = record(ssh.run_in_guest(guest, runner, remote_fuzz_script(pipeline)))
        for sub in ("crashes", "corpus"):
            record(ssh.copy_out(guest, runner, f"{pipeline.remote_dir}/{sub}", results_dir))
        if rnd >= rounds - 1:
            break
        steps += backend.power_off(guest)
        steps += backend.restore(guest, "pre-fuzz")
        steps += backend.start(guest)
        if not ssh.wait_for_ssh(guest, runner, sleep=ssh_sleep):
            steps.append(CmdResult(
                ["<wait_for_ssh:post-restore>"], 1, "", "Gast nach Restore nicht erreichbar",
            ))
            return False
        # Korpus zurueck in den (zurueckgesetzten) Gast – rekursiv (Verzeichnis).
        record(ssh.copy_in(
            guest, runner, corpus_local, pipeline.remote_dir, recursive=True,
        ))
    return ok


def _merge_corpus(src: str, dst: str) -> int:
    """``*.bin``(+``*.cov``) aus ``src`` nach ``dst`` kopieren (Dedup per Name).

    Korpus-Eintraege heissen nach ihrem SHA-1-Inhaltshash – gleiche Eingaben
    haben denselben Namen, daher genuegt "kopieren, falls nicht vorhanden" fuer
    laufuebergreifendes Zusammenfuehren ohne Duplikate. Gibt die Anzahl neu
    uebernommener Eingaben zurueck.
    """
    s, d = Path(src), Path(dst)
    if not s.is_dir():
        return 0
    d.mkdir(parents=True, exist_ok=True)
    added = 0
    for binfile in sorted(s.glob("*.bin")):
        target = d / binfile.name
        if target.exists():
            continue
        shutil.copy2(binfile, target)
        cov = binfile.with_suffix(".cov")
        if cov.exists():
            shutil.copy2(cov, d / cov.name)
        added += 1
    return added


def orchestrate(
    backend: Backend,
    guest: GuestConfig,
    pipeline: ToolPipeline,
    runner: Runner,
    project_root: str,
    results_dir: str,
    keep: bool = False,
    pubkey_path: str | None = None,
    driver_script: str | None = None,
    driver_verifier: bool = False,
    kernel_debs: list[str] | None = None,
    snapshot: bool = False,
    restore_rounds: int = 0,
    ephemeral_disk: bool = True,
    ssh_sleep: Callable[[float], None] = time.sleep,
    dry_run: bool = False,
    tarball_path: str | None = None,
    corpus_store: str | None = None,
) -> OrchestrationResult:
    """Die komplette Kette fahren. Bricht bei erstem Fehler ab (ausser destroy).

    ``tarball_path`` (im Parallel-Modus gesetzt): bereits gebautes kvr-Tarball
    wiederverwenden statt selbst zu packen – mehrere Gaeste teilen denselben
    Stand und packen nicht gleichzeitig dieselbe Datei.

    ``corpus_store``: persistenter Host-Korpus ueber Laeufe hinweg. Vor dem
    Fuzzing wird er in den Gast-Korpus eingespielt (Fortsetzen statt bei Null),
    nach dem Lauf werden die neuen Eingaben zurueckgefuehrt (Dedup per SHA-1).
    """
    steps: list[CmdResult] = []

    def record(res: CmdResult) -> bool:
        steps.append(res)
        return res.ok

    is_win = winprov.is_windows(pipeline)

    # 0) cloud-init-Seed bauen (user-data/meta-data -> seed.iso) und am Gast
    #    hinterlegen. Im Dry-Run werden keine Dateien geschrieben, nur der Plan.
    #    Windows nutzt kein cloud-init: dort ist das Golden-Image bereits per
    #    autounattend.xml provisioniert (OpenSSH + Schluessel), also kein Seed.
    if not is_win:
        seed_iso = str(Path(results_dir) / "seed.iso")
        ud_path = str(Path(results_dir) / "user-data")
        md_path = str(Path(results_dir) / "meta-data")
        nc_path = str(Path(results_dir) / "network-config")
        pubkey = cloudinit.read_pubkey(pubkey_path)
        if not dry_run:
            ud_path, md_path, nc_path = cloudinit.write_seed_files(
                results_dir, guest.ssh_user, pubkey, guest.name,
            )
        if not record(runner(cloudinit.genisoimage_argv(ud_path, md_path, seed_iso, nc_path))):
            return OrchestrationResult(backend.name, steps, results_dir, ok=False)
        guest.seed_iso = seed_iso

    # 0b) Pro-Lauf-Arbeitskopie des Images: die VM bootet einen Klon, sodass das
    #     Basis-Image unveraendert bleibt (cloud-init laeuft jeden Lauf frisch).
    if ephemeral_disk:
        guest.work_disk = str(Path(results_dir) / f"{guest.name}-disk.vmdk")

    # 0c) Serielle Konsole in eine Host-Datei schreiben, damit Kernel-Crashes
    #     auch dann geborgen werden, wenn der Bug die VM toetet (s.
    #     _harvest_serial_crashes). Nur fuer echte Kernel-Ziele sinnvoll.
    if pipeline.os_name != "demo" and guest.serial_log is None:
        guest.serial_log = str(Path(results_dir) / "serial.log")

    # 1) VM anlegen + starten.
    steps += backend.provision(guest)
    if steps and not steps[-1].ok:
        return OrchestrationResult(backend.name, steps, results_dir, ok=False)
    steps += backend.start(guest)
    if steps and not steps[-1].ok:
        return OrchestrationResult(backend.name, steps, results_dir, ok=False)

    # 2) Auf SSH warten.
    if not ssh.wait_for_ssh(guest, runner, sleep=ssh_sleep):
        steps.append(CmdResult(["<wait_for_ssh>"], 1, "", "Gast nicht per SSH erreichbar"))
        if not keep:
            steps += backend.destroy(guest)
        return OrchestrationResult(backend.name, steps, results_dir, ok=False)

    # 2.0) WICHTIG vor jeglichem apt/dpkg: warten, bis cloud-init den Erststart
    #      abgeschlossen hat. Sonst kollidiert die Kernel-Installation mit dem
    #      noch laufenden apt-Lauf von cloud-init (dpkg-Frontend-Lock) und der
    #      anschliessende Reboot wird abgelehnt (cloud-init haelt waehrend des
    #      Erststarts einen Shutdown-Inhibitor). '|| true' -> Schritt bricht
    #      nicht ab, falls cloud-init fehlt. (Fuer die kvr-Installation weiter
    #      unten ist der Wait zusaetzlich in remote_install_script enthalten.)
    if not is_win:
        record(ssh.run_in_guest(
            guest, runner,
            "command -v cloud-init >/dev/null && sudo cloud-init status --wait || true",
        ))

    # 2a) Optional: KASAN/KCOV-Kernel installieren und hineinbooten. Mehrere
    #     .deb sind erlaubt (z.B. linux-image + linux-headers – Letztere werden
    #     fuer den Bau von Out-of-tree-Modulen wie HEVD im Gast gebraucht). Der
    #     Reboot trennt SSH (Ergebnis daher nicht gewertet); danach erneut warten.
    if kernel_debs:
        remote_debs: list[str] = []
        for deb in kernel_debs:
            remote_deb = f"/tmp/{Path(deb).name}"
            remote_debs.append(remote_deb)
            record(ssh.copy_in(guest, runner, deb, remote_deb))
        quoted = " ".join(shlex.quote(d) for d in remote_debs)
        install_cmd = f"sudo dpkg -i {quoted} || sudo apt-get -y -f install"
        # GRUB gezielt auf den eigenen Kernel setzen (sonst bootet das Image
        # weiter seinen hoeheren Standardkernel, s. _grub_default_cmd).
        kver = _kernel_version_from_debs(kernel_debs)
        if kver:
            install_cmd += "; " + _grub_default_cmd(kver)
        record(ssh.run_in_guest(guest, runner, install_cmd))
        steps.append(ssh.run_in_guest(guest, runner, "sudo reboot"))
        ssh_sleep(10)
        if not ssh.wait_for_ssh(guest, runner, sleep=ssh_sleep):
            steps.append(CmdResult(
                ["<wait_for_ssh:post-reboot>"], 1, "",
                "Gast nach Kernel-Reboot nicht erreichbar",
            ))
            if not keep:
                steps += backend.destroy(guest)
            return OrchestrationResult(backend.name, steps, results_dir, ok=False)

    # 2b) Optional: Zieltreiber im Gast bauen/laden – auf dem FINALEN Kernel
    #     (nach einem evtl. Kernel-Reboot), z.B. den verwundbaren kvr_vuln.
    if driver_script:
        if is_win:
            remote_drv = winprov.driver_remote_path(driver_script)
            record(ssh.copy_in(guest, runner, driver_script, remote_drv))
            record(ssh.run_in_guest(
                guest, runner,
                winprov.driver_setup_cmd(remote_drv, verifier=driver_verifier),
            ))
            # Driver Verifier /standard armt erst nach einem Reboot; danach laedt
            # HEVD (start=auto) unter Verifier. Der Reboot trennt SSH -> erneut
            # warten, bis der Gast wieder erreichbar ist.
            if driver_verifier and not dry_run:
                steps.append(ssh.run_in_guest(guest, runner, winprov.reboot_cmd()))
                ssh_sleep(10)
                if not ssh.wait_for_ssh(guest, runner, sleep=ssh_sleep):
                    steps.append(CmdResult(
                        ["<wait_for_ssh:post-verifier-reboot>"], 1, "",
                        "Gast nach Verifier-Reboot nicht erreichbar",
                    ))
                    if not keep:
                        steps += backend.destroy(guest)
                    return OrchestrationResult(
                        backend.name, steps, results_dir, ok=False,
                    )
        else:
            remote_drv = f"/tmp/{Path(driver_script).name}"
            record(ssh.copy_in(guest, runner, driver_script, remote_drv))
            record(ssh.run_in_guest(guest, runner, f"sudo bash {shlex.quote(remote_drv)}"))

    # 2c) Snapshot fuer den einfachen Lauf (ohne Restore-Schleife) hier anlegen.
    #     Bei aktiver Restore-Schleife wird der Snapshot erst NACH der
    #     kvr-Installation gezogen (s.u.), damit ein Restore kvr behaelt.
    if snapshot and restore_rounds <= 0:
        steps += backend.snapshot(guest, "pre-fuzz")

    # 3) kvr in den Gast kopieren. Tarball einmal bauen; im Parallel-Modus wird
    #    es von aussen vorgebaut und geteilt (tarball_path), damit nicht mehrere
    #    Threads gleichzeitig dieselbe Datei schreiben.
    tarball = tarball_path
    if tarball is None:
        if not record(runner(tar_argv(project_root))):
            return OrchestrationResult(backend.name, steps, results_dir, ok=False)
        tarball = TARBALL
    mkdir = (winprov.mkdir_cmd(pipeline.remote_dir) if is_win
             else f"mkdir -p {shlex.quote(pipeline.remote_dir)}")
    record(ssh.run_in_guest(guest, runner, mkdir))
    record(ssh.copy_in(guest, runner, tarball, f"{pipeline.remote_dir}/{TARBALL}"))

    # 3b) Persistenten Korpus-Store (laufuebergreifend) in den Gast einspielen:
    #     der Lauf setzt dann auf dem bisher gefundenen Korpus auf statt bei Null.
    if corpus_store and not dry_run:
        corpus_local = str(Path(results_dir) / "corpus")
        Path(corpus_local).mkdir(parents=True, exist_ok=True)
        _merge_corpus(corpus_store, corpus_local)
        if any(Path(corpus_local).glob("*.bin")):
            record(ssh.copy_in(
                guest, runner, corpus_local, pipeline.remote_dir, recursive=True,
            ))

    # 4) Installieren + fuzzen + triagieren + Report.
    if restore_rounds > 0:
        # Restore-Schleife: einmal installieren, Snapshot NACH der Installation
        # (damit ein Restore kvr + Treiber behaelt), dann pro Runde fuzzen und
        # die VM nach einem Crash auf den Snapshot zuruecksetzen.
        record(ssh.run_in_guest(guest, runner, remote_install_script(pipeline)))
        # Der Snapshot ist fuer die Schleife zwingend (Restore-Punkt), daher
        # hier unabhaengig vom --snapshot-Flag anlegen.
        steps += backend.snapshot(guest, "pre-fuzz")
        ok_run = _run_restore_loop(
            backend, guest, runner, pipeline, results_dir,
            restore_rounds, ssh_sleep, steps, record,
        )
        record(ssh.run_in_guest(guest, runner, remote_triage_script(pipeline)))
    else:
        ok_run = record(ssh.run_in_guest(guest, runner, remote_setup_script(pipeline)))

    # 4b) Windows: ein HEVD-Bugcheck startet die VM per Reboot neu -> die
    #     SSH-Sitzung des Fuzz-Kommandos ist dann weg. Vor dem Bergen warten, bis
    #     der Gast nach dem Reboot wieder per SSH erreichbar ist, sonst scheitert
    #     das copy_out der Minidumps. Gab es keinen Crash, laeuft der Gast noch und
    #     wait_for_ssh kehrt beim ersten Versuch zurueck.
    if is_win and not dry_run:
        ssh.wait_for_ssh(guest, runner, sleep=ssh_sleep)

    # 5) Ergebnisse zurueckholen (auch bei Fehlschlag versuchen).
    if not dry_run:
        Path(results_dir).mkdir(parents=True, exist_ok=True)
    for sub in ("crashes", "reports"):
        record(ssh.copy_out(guest, runner, f"{pipeline.remote_dir}/{sub}", results_dir))

    # 5a) Windows: Minidumps (Bugcheck) vor dem Entfernen der VM herausholen. Ein
    #     echter HEVD-Bug startet die Maschine per Bugcheck neu -> kvr-im-Gast
    #     kommt nicht mehr zum Speichern; der Dump liegt dann unter
    #     C:\Windows\Minidump (s. _harvest_minidumps).
    if is_win:
        record(ssh.copy_out(
            guest, runner, "C:/Windows/Minidump",
            str(Path(results_dir) / "minidumps"),
        ))

    # 5b) Lauf-Korpus in den persistenten Store zurueckfuehren (laufuebergreifend
    #     wachsend, Dedup per SHA-1). Korpus hier explizit holen – der einfache
    #     Lauf (ohne Restore-Schleife) kopiert ihn sonst nicht heraus.
    if corpus_store and not dry_run:
        record(ssh.copy_out(guest, runner, f"{pipeline.remote_dir}/corpus", results_dir))
        _merge_corpus(str(Path(results_dir) / "corpus"), corpus_store)

    # 6) VM entfernen.
    if not keep:
        steps += backend.destroy(guest)

    # 7) Serielles Konsolen-Log auswerten: Crashes, die die VM toeteten (SSH-
    #    Abbruch) und daher nicht im Gast gespeichert werden konnten. Ein so
    #    geborgener Crash ist ein Erfolg -> Lauf gilt dann als ok.
    harvested = 0
    if not dry_run:
        harvested = _harvest_serial_crashes(guest, pipeline, results_dir)
        # Windows: zusaetzlich die geholten Minidumps als Crashes verbuchen.
        harvested += _harvest_minidumps(pipeline, results_dir)
    return OrchestrationResult(
        backend.name, steps, results_dir,
        ok=ok_run or harvested > 0, serial_crashes=harvested,
    )


def _merge_results(results_dir: str, parallel: int) -> dict[str, int]:
    """Crashes und Korpus der Einzel-VMs in ``results_dir`` zusammenfuehren.

    Jede VM schreibt in ``results_dir/vm-<i>/``; hier werden ``crashes`` und
    ``corpus`` flach nach ``results_dir/`` kopiert (Dateiname mit ``vm<i>-``
    praefixiert, damit gleichnamige Eintraege verschiedener VMs sich nicht
    ueberschreiben – .json/.bin eines Crashes behalten so denselben Stamm).
    Reports bleiben pro VM unter ``vm-<i>/reports``. Gibt die Anzahl
    zusammengefuehrter Dateien je Kategorie zurueck.
    """
    base = Path(results_dir)
    merged = {"crashes": 0, "corpus": 0}
    for sub in merged:
        dest = base / sub
        for i in range(parallel):
            src = base / f"vm-{i}" / sub
            if not src.is_dir():
                continue
            dest.mkdir(parents=True, exist_ok=True)
            for f in sorted(src.iterdir()):
                if f.is_file():
                    shutil.copy2(f, dest / f"vm{i}-{f.name}")
                    merged[sub] += 1
    return merged


def orchestrate_parallel(
    make_backend: Callable[[Runner], Backend],
    make_runner: Callable[[], Runner],
    base_guest: GuestConfig,
    pipeline: ToolPipeline,
    parallel: int,
    project_root: str,
    results_dir: str,
    keep: bool = False,
    pubkey_path: str | None = None,
    driver_script: str | None = None,
    driver_verifier: bool = False,
    kernel_debs: list[str] | None = None,
    snapshot: bool = False,
    restore_rounds: int = 0,
    ephemeral_disk: bool = True,
    ssh_sleep: Callable[[float], None] = time.sleep,
    dry_run: bool = False,
    merge: bool = True,
    corpus_store: str | None = None,
) -> list[OrchestrationResult]:
    """N Gaeste nebenlaeufig fahren, danach Crashes/Korpus zusammenfuehren.

    Durchsatz-Baustein (Saeule 3): mehrere VMs fuzzen parallel, jede voellig
    unabhaengig (eigener Name ``<name>-<i>``, eigener SSH-Port ``port+i``,
    eigener Ergebnisordner ``results_dir/vm-<i>`` und damit eigener Klon,
    Snapshot und Serial-Log). Ein VM-Tod beruehrt die anderen nicht. Am Ende
    werden die Funde und gewachsenen Korpora in ``results_dir`` vereint.

    ``parallel <= 1`` ist ein einzelner ``orchestrate``-Lauf direkt in
    ``results_dir`` (kein ``vm-0``-Unterordner) – verhaltensgleich zu frueher.
    Jeder Gast bekommt einen eigenen ``Runner``/``Backend`` (make_*), damit die
    Threads keinen Zustand teilen; echte Laeufe nutzen ``subprocess_runner``
    (blockiert in C -> echte Nebenlaeufigkeit fuer die VM-/SSH-Wartezeiten).
    """
    def _run(guest: GuestConfig, out: str, tb: str | None) -> OrchestrationResult:
        runner = make_runner()
        return orchestrate(
            make_backend(runner), guest, pipeline, runner, project_root, out,
            keep=keep, pubkey_path=pubkey_path, driver_script=driver_script,
            driver_verifier=driver_verifier,
            kernel_debs=kernel_debs, snapshot=snapshot,
            restore_rounds=restore_rounds, ephemeral_disk=ephemeral_disk,
            ssh_sleep=ssh_sleep, dry_run=dry_run, tarball_path=tb,
            corpus_store=corpus_store,
        )

    if parallel <= 1:
        return [_run(base_guest, results_dir, None)]

    # Tarball EINMAL bauen (sonst schrieben N Threads gleichzeitig dieselbe
    # Datei); alle Gaeste kopieren denselben Stand.
    shared_tarball: str | None = None
    if not dry_run:
        tb_res = make_runner()(tar_argv(project_root))
        if not tb_res.ok:
            return [OrchestrationResult("parallel", [tb_res], results_dir, ok=False)]
        shared_tarball = TARBALL

    def run_one(i: int) -> OrchestrationResult:
        guest = replace(
            base_guest, name=f"{base_guest.name}-{i}",
            ssh_port=base_guest.ssh_port + i,
        )
        return _run(guest, str(Path(results_dir) / f"vm-{i}"), shared_tarball)

    by_idx: dict[int, OrchestrationResult] = {}
    with ThreadPoolExecutor(max_workers=parallel) as ex:
        futs = {ex.submit(run_one, i): i for i in range(parallel)}
        for fut in as_completed(futs):
            by_idx[futs[fut]] = fut.result()
    results = [by_idx[i] for i in range(parallel)]

    if merge and not dry_run:
        _merge_results(results_dir, parallel)
    return results


# -- CLI -------------------------------------------------------------------
def _print_detection(caps: dict[str, Capability], chosen: str | None) -> None:
    print("Erkannte Virtualisierungs-Backends:")
    for name in ("kvm", "virtualbox", "vmware", "vsphere"):
        c = caps[name]
        mark = "✓" if c.available else "✗"
        acc = " [beschleunigt]" if c.accelerated else ""
        print(f"  {mark} {name:<11}{acc:<14} {c.details}")
    print(f"\nAuto-Auswahl: {chosen or 'KEINES verfuegbar'}")


def _tail(text: str, lines: int = 20) -> str:
    """Letzte ``lines`` nicht-leeren Zeilen eines Ausgabetexts, eingerueckt."""
    kept = [ln for ln in text.splitlines() if ln.strip()]
    return "\n".join("      " + ln for ln in kept[-lines:])


def _print_plan(result: OrchestrationResult) -> None:
    print(f"Backend: {result.backend}")
    print("Geplante/ausgefuehrte Kommandos:")
    failed = []
    for step in result.steps:
        # Im Dry-Run gibt es keine echten Rueckgabecodes -> nur Kommando zeigen.
        if getattr(step, "returncode", 0) == 0:
            print(f"  $ {ssh.join(step.argv)}")
        else:
            print(f"  [FEHLER rc={step.returncode}] $ {ssh.join(step.argv)}")
            failed.append(step)
    print(f"\nErgebnis-Verzeichnis: {result.results_dir}")
    if result.serial_crashes:
        print(f"Serielle Konsole: {result.serial_crashes} Crash(es) geborgen "
              f"(-> {result.results_dir}/crashes).")
    if failed:
        print("\nFehlgeschlagene Schritte (Details):")
        for step in failed:
            print(f"\n  rc={step.returncode}: {ssh.join(step.argv)}")
            if step.stderr.strip():
                print("    stderr:")
                print(_tail(step.stderr))
            if step.stdout.strip():
                print("    stdout:")
                print(_tail(step.stdout))
    # Fuzz-/Triage-Ausgabe immer zeigen (auch bei Erfolg) -> Iterationen,
    # Coverage, gefundene Crashes sind sonst unsichtbar.
    def _is_fuzz(step: CmdResult) -> bool:
        joined = " ".join(step.argv)
        return "kvr" in joined and ("fuzz" in joined or "triage" in joined)

    shown = [s for s in result.steps if _is_fuzz(s) and s.stdout.strip() and s not in failed]
    if shown:
        print("\nFuzz-/Triage-Ausgabe:")
        for step in shown:
            print(f"\n  $ {ssh.join(step.argv)}")
            print(_tail(step.stdout, 25))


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
    p.add_argument("--remote-dir", default="/home/kvr/kvr",
                   help="Zielverzeichnis im Gast (im Home des ssh_user, sonst keine Rechte).")
    p.add_argument("--results", default="vm-results", help="Host-Verzeichnis fuer Ergebnisse.")
    p.add_argument("--project-root", default=".", help="Projektwurzel (Quelle von kvr).")
    p.add_argument("--keep", action="store_true", help="VM nach dem Lauf nicht entfernen.")
    p.add_argument("--driver-setup", default=None,
                   help="Shell-Skript, das im Gast (nach evtl. Kernel-Reboot) laeuft, "
                        "z.B. virtualisation/scripts/setup-vuln-mod.sh.")
    p.add_argument("--driver-verifier", action="store_true",
                   help="Windows: Driver Verifier /standard auf HEVD.sys scharf "
                        "schalten (Special Pool &c.). Reicht -Verifier ans "
                        "Setup-Skript und rebootet den Gast, damit Verifier armt. "
                        "Nur mit --driver-setup (setup-hevd-win.ps1).")
    p.add_argument("--kernel-deb", action="append", default=None, dest="kernel_deb",
                   metavar="DEB",
                   help="KASAN/KCOV-Kernel-.deb; wird im Gast installiert, danach rebootet. "
                        "Mehrfach angeben fuer Image + Header (Header noetig fuer HEVD-Build).")
    p.add_argument("--snapshot", action="store_true",
                   help="Vor dem Fuzzing einen Snapshot 'pre-fuzz' anlegen.")
    p.add_argument("--restore-rounds", type=int, default=0, metavar="N",
                   help="Restore-Schleife: N Fuzzing-Runden, nach jeder Runde die VM "
                        "auf 'pre-fuzz' zuruecksetzen (impliziert --snapshot).")
    p.add_argument("--reuse-base-image", action="store_true",
                   help="Basis-Image direkt booten statt pro Lauf zu klonen "
                        "(schneller, aber das Image wird veraendert).")
    p.add_argument("--parallel", type=int, default=1, metavar="N",
                   help="N VMs nebenlaeufig fuzzen (je eigener Name/SSH-Port/"
                        "Ergebnisordner vm-<i>); Crashes+Korpus werden danach "
                        "zusammengefuehrt. Achtung: N x RAM/CPU auf dem Host.")
    p.add_argument("--corpus-store", default=None, metavar="DIR",
                   help="Persistenter Host-Korpus ueber Laeufe hinweg: vor dem "
                        "Fuzzing in den Gast eingespielt, danach um neue Funde "
                        "ergaenzt (Dedup per SHA-1). Bei --parallel von allen "
                        "VMs geteilt.")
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

    def build_backend(r: Runner) -> Backend:
        backend = get_backend(backend_name, runner=r)
        # KVM: Beschleunigung aus der Erkennung uebernehmen.
        if isinstance(backend, KvmBackend):
            backend.accelerated = caps["kvm"].accelerated
        return backend

    def make_runner() -> Runner:
        # Jeder (parallele) Gast bekommt einen eigenen Runner: im Dry-Run ein
        # frischer RecordingRunner, sonst der (zustandslose) subprocess_runner.
        return RecordingRunner() if args.dry_run else subprocess_runner

    # SSH-Key: --ssh-key, sonst der vorhandene ~/.ssh/id_ed25519.
    default_priv = os.path.expanduser("~/.ssh/id_ed25519")
    ssh_key = args.ssh_key or (default_priv if os.path.isfile(default_priv) else None)
    pubkey_path = args.ssh_pubkey or (f"{ssh_key}.pub" if ssh_key else None)

    guest = GuestConfig(
        image=args.image, name=args.name, cpus=args.cpus, memory_mb=args.memory,
        ssh_port=args.ssh_port, ssh_user=args.ssh_user, ssh_key=ssh_key,
        os_name=args.os_name,
    )
    # Windows-Gast: Linux-Standardpfad /home/kvr/kvr passt nicht -> Windows-Home.
    remote_dir = args.remote_dir
    if args.os_name == "windows" and remote_dir == "/home/kvr/kvr":
        remote_dir = winprov.DEFAULT_REMOTE_DIR
    pipeline = ToolPipeline(
        os_name=args.os_name, iterations=args.iterations,
        coverage=not args.no_coverage, remote_dir=remote_dir,
    )

    results = orchestrate_parallel(
        build_backend, make_runner, guest, pipeline, args.parallel,
        project_root=args.project_root, results_dir=args.results, keep=args.keep,
        pubkey_path=pubkey_path, driver_script=args.driver_setup,
        driver_verifier=args.driver_verifier,
        kernel_debs=args.kernel_deb,
        snapshot=args.snapshot or args.restore_rounds > 0,
        restore_rounds=args.restore_rounds,
        ephemeral_disk=not args.reuse_base_image,
        dry_run=args.dry_run,
        corpus_store=args.corpus_store,
    )

    if args.dry_run:
        print("[DRY-RUN] Es wurde nichts ausgefuehrt.\n")
    if len(results) == 1:
        _print_plan(results[0])
        ok = results[0].ok
    else:
        ok = all(r.ok for r in results)
        for i, r in enumerate(results):
            print(f"\n===== VM {i} [{'ok' if r.ok else 'FEHLER'}] =====")
            _print_plan(r)
        n_ok = sum(1 for r in results if r.ok)
        n_serial = sum(r.serial_crashes for r in results)
        print(f"\n== Zusammenfassung: {len(results)} VMs, {n_ok} ok, "
              f"{n_serial} Serial-Crash(es) gesamt. Crashes/Korpus "
              f"zusammengefuehrt in {args.results}/ (crashes, corpus).")
    if not args.dry_run:
        print("\nLauf erfolgreich." if ok else "\nLauf mit Fehlern (siehe oben).")
    return 0 if ok or args.dry_run else 1


if __name__ == "__main__":
    raise SystemExit(main())
