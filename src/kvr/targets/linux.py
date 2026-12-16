"""Linux-Kernel-Target.

Platzhalter-Implementierung. Hier wird spaeter die echte Anbindung ergaenzt:

* **syscall**: direkte Syscalls via ``ctypes``/``syscall(2)``; Coverage ueber KCOV
  (``/sys/kernel/debug/kcov``).
* **ioctl**: ``ioctl(2)`` gegen ein Geraet (``config.target.linux.device``).
* **procfs**: Schreib-/Lesezugriffe auf ``/proc``- bzw. ``/sys``-Eintraege.

Crash-Erkennung ueblicherweise ueber ``dmesg``/``/dev/kmsg`` (KASAN-, BUG-,
Oops-Meldungen) – das Fuzzing selbst MUSS in einer isolierten VM laufen.
"""

from __future__ import annotations

import logging

from kvr.targets.base import ExecResult, Target

log = logging.getLogger("kvr.target.linux")


class LinuxTarget(Target):
    os_name = "linux"

    def setup(self) -> None:
        self.interface = self.config.target.linux.interface
        self.device = self.config.target.linux.device
        log.warning(
            "LinuxTarget ist ein Stub – interface=%s device=%s. "
            "Echte Syscall/IOCTL-Anbindung noch nicht implementiert.",
            self.interface,
            self.device,
        )

    def execute(self, payload: bytes) -> ExecResult:
        # TODO: Testfall tatsaechlich an syscall/ioctl/procfs uebergeben und
        #       dmesg auf KASAN/BUG/Oops pruefen. Bis dahin: kein Crash.
        return ExecResult(crashed=False, output="linux-stub")

    def describe(self) -> str:
        iface = getattr(self, "interface", self.config.target.linux.interface)
        return f"Linux-Kernel (interface={iface})"
