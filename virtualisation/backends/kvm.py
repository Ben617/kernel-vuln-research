"""KVM/QEMU-Backend (``qemu-system-x86_64``).

Startet das Basis-Image direkt mit QEMU, NAT-Userspace-Netz mit SSH-Weiterleitung
(Host ``ssh_port`` -> Gast 22) und – falls vorhanden – KVM-Beschleunigung. Eine
cloud-init-Seed-ISO (Benutzer + SSH-Key, gebaut in ``virtualisation.cloudinit``)
wird ueber ``guest.seed_iso`` als zweites Laufwerk angehaengt.

QEMU legt keine persistente VM-Definition an; ``provision`` ist daher leer, der
Lebenszyklus steckt in ``start``/``destroy``.
"""

from __future__ import annotations

from virtualisation.base import Backend, CmdResult, GuestConfig, Runner, subprocess_runner

# PID-Datei des QEMU-Prozesses (im Arbeitsverzeichnis des Orchestrators).
PIDFILE = "kvr-qemu.pid"


def start_argv(guest: GuestConfig, accelerated: bool = True, seed_iso: str | None = None,
               pidfile: str = PIDFILE) -> list[str]:
    argv = ["qemu-system-x86_64"]
    if accelerated:
        argv += ["-enable-kvm"]
    argv += [
        "-m", str(guest.memory_mb),
        "-smp", str(guest.cpus),
        "-drive", f"file={guest.image},if=virtio",
    ]
    if seed_iso:
        argv += ["-drive", f"file={seed_iso},if=virtio,format=raw"]
    argv += [
        "-netdev", f"user,id=net0,hostfwd=tcp::{guest.ssh_port}-:22",
        "-device", "virtio-net-pci,netdev=net0",
        "-display", "none",
        "-daemonize",
        "-pidfile", pidfile,
    ]
    return argv


def poweroff_argv(pidfile: str = PIDFILE) -> list[str]:
    """QEMU ueber die PID-Datei beenden."""
    return ["pkill", "-F", pidfile]


class KvmBackend(Backend):
    name = "kvm"

    def __init__(self, runner: Runner = subprocess_runner, accelerated: bool = True) -> None:
        super().__init__(runner=runner)
        self.accelerated = accelerated

    def provision(self, guest: GuestConfig) -> list[CmdResult]:
        # QEMU braucht keine persistente Definition; Provisionierung ist no-op.
        return []

    def start(self, guest: GuestConfig) -> list[CmdResult]:
        return self._run_all([
            start_argv(guest, accelerated=self.accelerated, seed_iso=guest.seed_iso),
        ])

    def destroy(self, guest: GuestConfig) -> list[CmdResult]:
        return [self.runner(poweroff_argv())]
